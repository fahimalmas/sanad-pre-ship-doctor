<div align="center">

<img src="docs/assets/sanad_preship_logo_512.png" alt="Sanad Pre-Ship Doctor Logo" width="120" />

# 🛡️ Sanad Pre-Ship Doctor — Secret & Prompt Gate

**Free 100% Offline 4-in-1 Pre-Launch Security, Trojan Unicode, Bilingual Prompt-Injection & Config Auditor (`SKILL.md` Standard)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B%20(Stdlib%20Only)-3776AB.svg)](requirements.txt)
[![Offline](https://img.shields.io/badge/Network-100%25%20Offline%20%7C%20Zero%20API%20Keys-10b981.svg)](#core-guarantees)
[![Tests](https://img.shields.io/badge/Tests-8%2F8%20Passing-22c55e.svg)](tests/test_doctor.py)
[![Agensi Skill](https://img.shields.io/badge/Agensi%20Skill-Free%20(%240)-f59e0b.svg)](https://www.agensi.io/skills/sanad-pre-ship-doctor-secret-prompt-gate)

👉 **[Use One-Click on Agensi (Free $0)](https://www.agensi.io/skills/sanad-pre-ship-doctor-secret-prompt-gate)** · **[GitHub Repo](https://github.com/fahimalmas/sanad-pre-ship-doctor)** · **[Upgrade: Sanad Policy Decision Engine ($9)](https://www.agensi.io/skills/sanad-policy-decision-engine)**

</div>

---

## ✨ Why Sanad Pre-Ship Doctor?

Most security scanners check **either** leaked code secrets **or** AI prompts — almost none protect **both** in one zero-dependency offline run while keeping detected passwords masked from the AI model itself.

**Sanad Pre-Ship Doctor** turns **Claude Code**, **OpenAI Codex**, **Cursor**, or your **terminal** into a read-only pre-launch gate before you `git push`, build Docker images, or install third-party `SKILL.md` / MCP bundles:

1. **Secrets & High-Entropy Detector (`SEC-*`):** Catches vendor keys, PEM private-key headers, inline database URI credentials, and high-entropy assignments — **masking matched values (`prefix****suffix`) before they ever enter stdout, HTML, SVG, JSON, or LLM context**.
2. **Trojan Source & Invisible Unicode Guard (`UNI-*`):** Detects BiDi directional override controls, hidden zero-width smuggling characters (safely allowing emoji ZWJ ligatures & UTF-8 BOMs), and Latin/Cyrillic mixed-script homoglyphs.
3. **Bilingual English + Arabic Prompt Gate (`PI-*`):** Screens Markdown docs, RAG files, `.cursorrules`, `SKILL.md`, and code comments for English & Arabic override cues, chat-template delimiter spoofing, pipe-to-shell cues, and hidden HTML instruction blocks (while distinguishing `evals/` & `tests/` fixtures clearly).
4. **Pre-Ship Hygiene Audit (`CFG-*`):** Verifies `.gitignore` exclusions for `.env` and key files (supporting wildcards and nested folders), plus Dockerfile non-root `USER`, CORS wildcard + credentials, disabled TLS checks, development debug flags, and plain-HTTP remote MCP configs.

---

## 📸 Visual Outputs

### 1. Executive Risk Audit Dashboard (`BLOCK / WARN`) — All Secrets Masked
![Blocked Audit Dashboard](docs/assets/01_blocked_audit_dashboard.png)

### 2. Clean Readiness Scorecard (`100 / 100 · PASS`)
![Clean Pass Scorecard](docs/assets/02_clean_pass_scorecard.png)

### 3. Zero-Dependency CLI Output
![CLI Terminal Output](docs/assets/03_cli_offline_terminal.png)

---

## ⚡ Quick Start

### Option 1: Install as an AI Agent Skill (`Claude Code` / `Codex` / `Cursor`)
Install directly from GitHub (`SKILL.md` at repository root) or via **[Agensi ($0 Free)](https://www.agensi.io/skills/sanad-pre-ship-doctor-secret-prompt-gate)**:

```sh
npx skills add fahimalmas/sanad-pre-ship-doctor --skill sanad-pre-ship-doctor
```

Or copy this folder into `~/.codex/skills/sanad-pre-ship-doctor` (or `~/.claude/skills/sanad-pre-ship-doctor`), then ask your agent:
> *"Use `sanad-pre-ship-doctor` to scan this project directory and generate an HTML report and SVG scorecard without modifying source files."*

### Option 2: Direct CLI Execution (Zero `pip install`)
Requires **Python 3.9+ standard library only** (`Git` optional for `--staged`):

```sh
# Full repository scan with interactive HTML dashboard + SVG badge
python scripts/doctor.py /path/to/repo --html-out pre_ship_report.html --svg-out scorecard.svg

# Audit Git staged files only before committing
python scripts/doctor.py /path/to/repo --staged

# Output Markdown or JSON (exit codes: 0=PASS, 1=WARN, 2=BLOCK)
python scripts/doctor.py /path/to/repo --format json
```

---

## 🛡️ Core Guarantees
- **100% Offline & Local:** Runs strictly on Python's standard library (`zero` external pip packages, `zero` network requests, `zero` API keys).
- **Strictly Read-Only on Targets:** Never modifies your source code (`SHA-256` verified unchanged before & after).
- **Strict Redaction:** Secret tokens are masked immediately (`sk-p****1122`) before leaving `scripts/doctor.py`.

---

## 🧪 Running Verification Tests

```sh
python tests/test_doctor.py
python scripts/doctor.py .
```

All 8 automated unit, stdin-pipe, redaction, immutability, XSS-escaping, and self-scan tests verify the scanner cleanly.

---

## 🔗 Ecosystem by Fahim Almas

- 🧠 **[Sanad AI Decision Engine (GitHub)](https://github.com/fahimalmas/sanad_ai_decision_engine)** — Open-source FastAPI + ChromaDB RAG policy & contract verification engine.
- ⚡ **[Sanad Policy Decision Engine (Agensi Skill · $9)](https://www.agensi.io/skills/sanad-policy-decision-engine)** — Plug-and-play Agent Skill for legal/procurement contract auditing, verbatim page citations, and measured abstention.
- 🌐 **Portfolio:** [https://www.fmas.dev/](https://www.fmas.dev/) · ✉️ **Contact:** [fahim@fmas.dev](mailto:fahim@fmas.dev)

---

## 📄 License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for details.  
Copyright (c) 2026 **Fahim Almas (FAHIM ALMAS - fmas.dev)**. All rights reserved.
