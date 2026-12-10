# Sanad Pre-Ship Doctor — Audit Rubric & Exit Codes

## 1. Scoring Model
Every audit starts at **100 points** and subtracts fixed weights per finding across four engines:

| Severity | Weight | Meaning |
|---|---:|---|
| `CRITICAL` | -25 | Active secret/private key exposure, unprotected `.env`, BiDi control in code, or exfiltration/HTML-hidden override |
| `HIGH` | -15 | High-entropy credential assignment, invisible zero-width chars in code, homoglyphs, CORS+credentials wildcard, TLS bypass, injection cues |
| `MEDIUM` | -6 | Root Docker user, plain-HTTP MCP endpoint, development debug/reload enabled, invisible chars in docs |
| `LOW` | -2 | Packaging metadata recommendation (e.g., missing `SKILL.md` YAML frontmatter) |

Scores are clamped to `[0, 100]`.

## 2. Verdicts & Exit Codes

| Verdict | Condition | CLI Exit Code | Recommended Action |
|---|---|---:|---|
| **PASS** | Score >= 85 and 0 Critical/High | `0` | Safe to push, tag, or install |
| **WARN** | Score 50–84, or >=1 High (0 Critical) | `1` | Review highlighted locations before public release |
| **BLOCK** | Score < 50 or >=1 Critical | `2` | Stop release/push immediately and remediate |

Pass `--exit-zero` when running inside exploratory agent sessions that inspect findings interactively before fixing them.

## 3. File Handling Rules
- Strictly read-only on scanned targets.
- Skips binary assets, dependency trees (`node_modules`, `.venv`, `dist`, `build`, `.git`), and files > 1 MB.
- Normalizes Arabic orthographic variants before screening bilingual prompt boundaries without penalizing normal RTL Arabic content or standard UTF-8 BOM headers.
