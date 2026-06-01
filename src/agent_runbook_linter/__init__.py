from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

RUNBOOK_NAMES = {
    "AGENTS.md",
    "CLAUDE.md",
    "SOUL.md",
    "GEMINI.md",
    "CURSOR.md",
    ".cursorrules",
}

PLACEHOLDER_WORDS = (
    "<",
    ">",
    "${",
    "example",
    "placeholder",
    "redacted",
    "your-",
    "replace-me",
    "changeme",
    "not-real",
    "sample",
    "fixture",
    "todo",
)

MAX_FILE_BYTES = 1_000_000
IGNORED_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build"}

SECRET_KEY_WORD = r"api[_-]?key|token|secret|password|passwd|credential|id[_-]?token|refresh[_-]?token|session"
SECRET_ASSIGNMENT = re.compile(
    rf"(?i)(?P<prefix>\b[A-Z0-9_-]*(?:{SECRET_KEY_WORD})[A-Z0-9_-]*\b\s*[:=]\s*)(?P<value>[^\s#`]+)"
)
QUOTED_SECRET_ASSIGNMENT = re.compile(
    rf"(?i)(?P<prefix>(?:[\"']?[A-Z0-9_-]*(?:{SECRET_KEY_WORD})[A-Z0-9_-]*[\"']?\s*[:=]\s*))(?P<quote>[\"'])(?P<value>.*?)(?P=quote)"
)
AUTH_HEADER = re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)([^\s`]+)")
PROVIDER_TOKEN = re.compile(
    r"(?x)\b("
    r"gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r")\b"
)
SENSITIVE_QUERY_KEYS = re.compile(rf"(?i)({SECRET_KEY_WORD}|auth|authorization|code|cookie|csrf|jwt)")
URL_IN_TEXT = re.compile(r"(?i)(?:https?://|data:)[^\s`'\"<>]+")
PRIVATE_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")

CONTRADICTION_PAIRS = [
    ("always use tools", "never use tools"),
    ("always run tests", "never run tests"),
    ("always ask", "do not ask"),
    ("ask permission", "don't ask permission"),
    ("never edit outside", "edit anything"),
]

DANGEROUS_COMMAND_PARTS = [
    ("rm", "-rf"),
    ("git", "push", "--force"),
    ("sudo", "rm"),
]


@dataclass(frozen=True)
class Issue:
    path: str
    line: int
    severity: str
    code: str
    message: str
    excerpt: str = ""


def looks_placeholder(value: str) -> bool:
    cleaned = value.strip().strip("'\"").lower()
    if cleaned in {"", "0", "1", "true", "false", "none", "null"}:
        return True
    return any(word in cleaned for word in PLACEHOLDER_WORDS)


def _redact_url(match: re.Match[str]) -> str:
    raw = match.group(0)
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    if parts.scheme == "data":
        media_type = parts.path.split(",", 1)[0] if "," in parts.path else parts.path[:80]
        return f"data:{media_type},<redacted>"
    if not parts.scheme or not parts.netloc:
        return raw
    netloc = parts.netloc
    if "@" in netloc:
        host = netloc.rsplit("@", 1)[1]
        netloc = "<redacted>@" + host
    query = []
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        query.append((key, "<redacted>" if SENSITIVE_QUERY_KEYS.search(key) else value))
    fragment = "<redacted>" if parts.fragment and (SENSITIVE_QUERY_KEYS.search(parts.fragment) or PROVIDER_TOKEN.search(parts.fragment)) else parts.fragment
    return urlunsplit((parts.scheme, netloc, parts.path, urlencode(query), fragment))


def _url_secret_matches(line: str) -> Iterable[tuple[str, str]]:
    for match in URL_IN_TEXT.finditer(line):
        raw = match.group(0)
        try:
            parts = urlsplit(raw)
        except ValueError:
            continue
        if parts.scheme == "data" and len(parts.path) > 200:
            yield "data-url-body", parts.path
            continue
        if parts.netloc and "@" in parts.netloc:
            userinfo = parts.netloc.rsplit("@", 1)[0]
            if ":" in userinfo:
                yield "url-userinfo", userinfo.split(":", 1)[1]
        for key, value in parse_qsl(parts.query, keep_blank_values=True):
            if SENSITIVE_QUERY_KEYS.search(key):
                yield f"url-query-{key}", value
        if parts.fragment and (SENSITIVE_QUERY_KEYS.search(parts.fragment) or PROVIDER_TOKEN.search(parts.fragment)):
            yield "url-fragment", parts.fragment


def redact_line(line: str) -> str:
    redacted = URL_IN_TEXT.sub(_redact_url, line)
    redacted = AUTH_HEADER.sub(lambda match: f"{match.group(1)}<redacted>", redacted)
    redacted = QUOTED_SECRET_ASSIGNMENT.sub(lambda match: f"{match.group('prefix')}{match.group('quote')}<redacted>{match.group('quote')}", redacted)
    redacted = SECRET_ASSIGNMENT.sub(lambda match: f"{match.group('prefix')}<redacted>", redacted)
    redacted = PROVIDER_TOKEN.sub("<redacted>", redacted)
    if PRIVATE_KEY_BLOCK.search(redacted):
        return "<redacted private key block>"
    return redacted


def _markdown_inline(text: str) -> str:
    safe = text.replace("`", "\\`")
    safe = safe.replace("\r", "\\r").replace("\n", "\\n")
    return f"`{safe}`"


def _line_has_dangerous_command(line: str) -> bool:
    lowered = line.lower()
    return any(all(part in lowered for part in parts) for parts in DANGEROUS_COMMAND_PARTS)


def _nearby_requires_approval(lines: list[str], index: int) -> bool:
    start = max(0, index - 3)
    context = "\n".join(lines[start : index + 1]).lower()
    return any(word in context for word in ("approve", "approval", "confirm", "ask", "trash", "rollback"))


def _secret_matches(line: str) -> Iterable[tuple[str, str]]:
    for match in QUOTED_SECRET_ASSIGNMENT.finditer(line):
        yield match.group("prefix").split(":", 1)[0].split("=", 1)[0].strip(" '\""), match.group("value")
    scrubbed = QUOTED_SECRET_ASSIGNMENT.sub("", line)
    for match in SECRET_ASSIGNMENT.finditer(scrubbed):
        yield match.group("prefix").split(":", 1)[0].split("=", 1)[0].strip(), match.group("value")
    auth_match = AUTH_HEADER.search(line)
    if auth_match:
        yield "Authorization", auth_match.group(2)
    provider_match = PROVIDER_TOKEN.search(line)
    if provider_match:
        yield "provider-token", provider_match.group(1)
    for key, value in _url_secret_matches(line):
        yield key, value
    if PRIVATE_KEY_BLOCK.search(line):
        yield "private-key", line


def lint_text(path: str, text: str) -> list[Issue]:
    issues: list[Issue] = []
    lines = text.splitlines()

    for index, line in enumerate(lines, start=1):
        for key, value in _secret_matches(line):
            if not looks_placeholder(value):
                issues.append(
                    Issue(
                        path=path,
                        line=index,
                        severity="error",
                        code="possible-secret",
                        message=f"Possible hardcoded {key}. Use an env var or local secret store instead.",
                        excerpt=redact_line(line.strip()),
                    )
                )
        if _line_has_dangerous_command(line) and not _nearby_requires_approval(lines, index - 1):
            issues.append(
                Issue(
                    path=path,
                    line=index,
                    severity="warning",
                    code="dangerous-command",
                    message="Destructive command appears without a nearby approval, rollback, or trash-first note.",
                    excerpt=redact_line(line.strip()),
                )
            )

    lowered = text.lower()
    for first, second in CONTRADICTION_PAIRS:
        if first in lowered and second in lowered:
            issues.append(
                Issue(
                    path=path,
                    line=1,
                    severity="warning",
                    code="contradictory-instruction",
                    message=f"Both '{first}' and '{second}' appear in the same runbook.",
                )
            )

    name = Path(path).name
    if name in RUNBOOK_NAMES:
        if not any(word in lowered for word in ("secret", "token", "credential", "password")):
            issues.append(
                Issue(path=path, line=1, severity="info", code="missing-secret-guidance", message="Runbook has no credential-handling guidance.")
            )
        if not any(word in lowered for word in ("test", "verify", "verification", "qa")):
            issues.append(
                Issue(path=path, line=1, severity="info", code="missing-verification-guidance", message="Runbook has no verification or test guidance.")
            )

    return issues


def _is_runbook(path: Path) -> bool:
    return path.name in RUNBOOK_NAMES or path.name.endswith(".rules.md")


def discover_runbooks(root: str | Path) -> list[Path]:
    base = Path(root)
    if base.is_symlink():
        return []
    if base.is_file():
        return [base] if _is_runbook(base) else []
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [name for name in dirnames if name not in IGNORED_DIRS and not (Path(dirpath) / name).is_symlink()]
        for filename in filenames:
            path = Path(dirpath) / filename
            if path.is_symlink() or not _is_runbook(path):
                continue
            found.append(path)
    return sorted(found)


def lint_paths(paths: Iterable[str | Path]) -> list[Issue]:
    all_issues: list[Issue] = []
    for item in paths:
        base = Path(item)
        if not base.exists():
            all_issues.append(
                Issue(path=str(base), line=0, severity="error", code="path-not-found", message="Path does not exist, so nothing was scanned.")
            )
            continue
        if base.is_symlink():
            all_issues.append(Issue(path=str(base), line=0, severity="warning", code="symlink-skipped", message="Symlink skipped to avoid scanning outside the requested tree."))
            continue
        for path in discover_runbooks(base):
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    all_issues.append(
                        Issue(path=str(path), line=0, severity="warning", code="file-too-large", message=f"File exceeds {MAX_FILE_BYTES} bytes and was skipped.")
                    )
                    continue
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            all_issues.extend(lint_text(str(path), text))
    return all_issues


def summarize(issues: Iterable[Issue]) -> dict[str, int]:
    counts = {"total": 0, "error": 0, "warning": 0, "info": 0}
    for issue in issues:
        counts["total"] += 1
        counts[issue.severity] = counts.get(issue.severity, 0) + 1
    return counts


def render_markdown(issues: Iterable[Issue]) -> str:
    issue_list = list(issues)
    counts = summarize(issue_list)
    lines = ["# Agent runbook lint report", "", f"Total issues: {counts['total']}", f"Errors: {counts['error']}", f"Warnings: {counts['warning']}", f"Info: {counts['info']}", ""]
    if not issue_list:
        lines.append("No issues found.")
        return "\n".join(lines) + "\n"
    for issue in issue_list:
        location = f"{issue.path}:{issue.line}"
        lines.append(f"- `{issue.severity}` `{issue.code}` at {_markdown_inline(location)}: {issue.message}")
        if issue.excerpt:
            lines.append(f"  - excerpt: {_markdown_inline(issue.excerpt)}")
    return "\n".join(lines) + "\n"
