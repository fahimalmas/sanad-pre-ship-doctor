---
name: sanad-pre-ship-doctor
description: >
  Offline 4-in-1 pre-launch security, secret-redaction, Trojan Unicode, bilingual (EN/AR)
  prompt-injection, and config readiness scanner built strictly on Python 3.9+ standard library.
  Generates PASS/WARN/BLOCK verdicts, 0-100 readiness scores, masked evidence, SVG scorecards,
  and interactive HTML audit dashboards without altering source files or requiring API keys.
version: 1.0.0
---

# Sanad Pre-Ship Doctor

Self-contained offline, read-only pre-launch security and readiness scanner for software
repositories, `.env` setups, MCP configs, third-party `SKILL.md` bundles, and bilingual
(English + Arabic) RAG documents.

## Core Guarantees
- **Single Self-Contained Script (`scripts/doctor.py`):** Runs strictly on Python 3.9+ standard library modules. No external packages, API keys, or network access required.
- **Strictly Read-Only on Targets:** Never modifies or rewrites scanned source files. Optional reports are written only when explicitly requested via `--json-out`, `--md-out`, `--svg-out`, or `--html-out`.
- **Mandatory Secret Masking:** Matched credentials are redacted immediately (showing only masked fragments) before reaching stdout, JSON, Markdown, SVG, HTML, or LLM context.

## When to Run This Skill
Run this skill whenever the user asks to:
- Audit a repository before `git commit`, `git push`, Docker build, or public release.
- Inspect a third-party codebase, prompt dataset, RAG corpus, MCP config, or `SKILL.md` bundle for concealed Unicode controls or untrusted directives.
- Generate a 0–100 pre-ship scorecard (`SVG` / `HTML` / `Markdown`) summarizing security and configuration blockers.

## How to Run

### Option A: Local Package / CLI Execution
When the skill directory is installed locally on disk, execute:

```sh
python scripts/doctor.py "<TARGET_PATH>" --format json --html-out "<OUTPUT_DIR>/pre_ship_report.html" --svg-out "<OUTPUT_DIR>/scorecard.svg" --exit-zero
```

### Option B: Direct MCP / In-Memory Execution (`get_skill`)
When loaded through an MCP skill registry without installing files into the project:
1. Fetch `scripts/doctor.py` using `get_skill({ slug, file: "scripts/doctor.py" })`.
2. Resolve a Python 3.9+ interpreter (`python3`, `python`, or `py -3`). If Python is missing, stop and inform the user.
3. Pipe `scripts/doctor.py` cleanly into stdin (`python3 - "<TARGET_PATH>" --format json --exit-zero`) or execute an exact unmodified temporary copy and remove the temporary file afterward.

### Useful Flags
- `--staged`: Audit only Git-staged files before committing (requires Git).
- `--skip-config`: Audit only secrets, Unicode, and prompt risks (ideal for raw text folders).
- `--exclude "<glob>"`: Exclude additional file globs (also respects `.preshipignore` in target root).
- `--md-out <file.md>`: Save a GitHub-ready Markdown audit table.
- Omit `--exit-zero` in CI/pre-push hooks (`PASS=0`, `WARN=1`, `BLOCK=2`).

## Interpreting Results & Remediation
1. Consult [references/audit_rubric.md](references/audit_rubric.md) for severity weights (`CRITICAL -25`, `HIGH -15`, `MEDIUM -6`, `LOW -2`) and verdict thresholds (`PASS`, `WARN`, `BLOCK`).
2. Never print or request raw secrets, and never read raw `.env` or private-key files into chat context.
3. Summarize the verdict, numeric score, scanned file count, category counts (`Secrets`, `Unicode`, `Prompt Gate`, `Ship Config`), masked findings with `file:line`, and prioritized steps from [references/remediation_playbook.md](references/remediation_playbook.md).

## Related Workflow
For evidence-grounded auditing of corporate policies, compliance handbooks, or vendor contracts (with verbatim page citations, redline diffs, and measured abstention), see **Sanad Policy Decision Engine** by Fahim Almas on Agensi.
