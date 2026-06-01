from __future__ import annotations

import argparse
import json
from dataclasses import asdict

from . import lint_paths, render_markdown, summarize


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint agent instruction files for unsafe rules and credential leaks.")
    parser.add_argument("paths", nargs="+", help="Files or directories to scan")
    parser.add_argument("--json", action="store_true", help="Write JSON instead of markdown")
    parser.add_argument("--no-fail", action="store_true", help="Always exit 0")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    issues = lint_paths(args.paths)
    if args.json:
        print(json.dumps({"summary": summarize(issues), "issues": [asdict(issue) for issue in issues]}, indent=2))
    else:
        print(render_markdown(issues), end="")
    has_error = any(issue.severity == "error" for issue in issues)
    return 0 if args.no_fail or not has_error else 2


if __name__ == "__main__":
    raise SystemExit(main())
