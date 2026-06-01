from agent_runbook_linter import lint_paths, lint_text, render_markdown, summarize


def test_detects_secret_assignment_built_at_runtime():
    value = "x" * 24
    line = "SERVICE_" + "TOKEN='" + value + "'\n"
    issues = lint_text("AGENTS.md", line)
    assert any(issue.code == "possible-secret" for issue in issues)
    report = render_markdown(issues)
    assert value not in report
    assert "<redacted>" in report


def test_redacts_quoted_secret_with_spaces():
    value = "first second third"
    line = "SERVICE_" + "TOKEN=\"" + value + "\"\n"
    report = render_markdown(lint_text("AGENTS.md", line))
    assert value not in report
    assert "<redacted>" in report


def test_detects_auth_header_and_provider_token_without_assignment():
    value = "x" * 30
    auth_line = "Authorization: " + "Bear" + "er " + value + "\n"
    prefixed = "sk-" + ("a" * 30) + "\n"
    issues = lint_text("AGENTS.md", auth_line + prefixed)
    assert sum(issue.code == "possible-secret" for issue in issues) >= 2
    report = render_markdown(issues)
    assert value not in report
    assert "sk-" + ("a" * 30) not in report


def test_detects_url_userinfo_and_sensitive_query_values():
    value = "x" * 24
    text = "Fetch https://user:" + value + "@example.test/path?api_key=" + value + "&page=home\n"
    issues = lint_text("AGENTS.md", text)
    assert sum(issue.code == "possible-secret" for issue in issues) >= 2
    report = render_markdown(issues)
    assert value not in report
    assert "<redacted>@example.test" in report


def test_allows_placeholder_secret():
    issues = lint_text("AGENTS.md", "SERVICE_TOKEN='<service-token>'\n")
    assert not any(issue.code == "possible-secret" for issue in issues)


def test_detects_contradictory_tool_rules():
    text = "Always use tools before replying.\nNever use tools for this repo.\n"
    issues = lint_text("AGENTS.md", text)
    assert any(issue.code == "contradictory-instruction" for issue in issues)


def test_summary_and_markdown_report():
    command = "rm" + " -rf" + " /tmp/build"
    issues = lint_text("SOUL.md", command + "\n")
    summary = summarize(issues)
    report = render_markdown(issues)
    assert summary["total"] >= 1
    assert "runbook lint report" in report.lower()
    assert "SOUL.md" in report


def test_dangerous_command_excerpt_is_redacted_and_markdown_safe():
    value = "x" * 24
    command = "rm" + " -rf" + " /tmp/build SERVICE_" + "TOKEN='" + value + "' `fake`"
    report = render_markdown(lint_text("SOUL.md", command + "\n"))
    assert value not in report
    assert "<redacted>" in report
    assert "\\`fake\\`" in report


def test_nonexistent_path_is_an_error(tmp_path):
    missing = tmp_path / "missing"
    issues = lint_paths([missing])
    assert any(issue.code == "path-not-found" and issue.severity == "error" for issue in issues)


def test_symlink_is_skipped(tmp_path):
    target = tmp_path / "outside.md"
    target.write_text("SERVICE_TOKEN='" + ("x" * 24) + "'\n", encoding="utf-8")
    link = tmp_path / "AGENTS.md"
    link.symlink_to(target)
    issues = lint_paths([link])
    assert any(issue.code == "symlink-skipped" for issue in issues)
