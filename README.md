# Agent runbook linter

Agent instruction files grow fast. One note demands tool use, another forbids it, and a copied credential line sits in the middle. This CLI catches that before the file gets committed.

It scans files like `AGENTS.md`, `CLAUDE.md`, `SOUL.md`, and `.cursorrules` for:

- hardcoded credential-looking assignments, auth headers, provider token shapes, and private-key blocks
- contradictory rules
- destructive shell commands without a nearby approval or rollback note
- missing credential-handling and verification guidance

## Install

```bash
python -m pip install .
```

## Use

```bash
agent-runbook-linter AGENTS.md
agent-runbook-linter . --json
```

The command exits with code `2` when it finds an error-level issue. Use `--no-fail` if you only want a report.

## Safety posture

The scanner skips symlinks and files over 1 MB by default. That avoids a hostile repo tricking the linter into reading private files outside the scan tree or chewing through giant generated files.

Markdown reports redact detected credential values and escape inline-code backticks in excerpts. JSON output carries the same redacted excerpts.

## What it will not do

This is a linter, not a policy engine. It points out risky text and obvious contradictions. A human still decides whether the instruction is right.

## Development

```bash
PYTHONPATH=src python -m pytest -q
```

No API keys are required. Do not put real credentials in tests, docs, fixtures, or example output.
