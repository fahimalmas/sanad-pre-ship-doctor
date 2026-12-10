#!/usr/bin/env python3
"""Sanad Pre-Ship Doctor — Offline 4-in-1 Secret, Trojan Unicode, Bilingual Prompt Gate & Config Auditor.

Copyright (c) 2026 Fahim Almas — Sanad Pre-Ship Doctor
Python 3.9+ standard library only. Strictly read-only on targets; zero network calls.
"""

from __future__ import annotations

import argparse
import fnmatch
import html
import json
import math
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Pattern, Set, Tuple

# ---------------------------------------------------------------------------
# Shared Data Model & Strict Masking Helpers
# ---------------------------------------------------------------------------

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 6,
    "LOW": 2,
    "INFO": 0,
}

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


@dataclass(frozen=True)
class Finding:
    """Single deterministic audit finding produced without modifying source files."""

    check_id: str
    category: str
    severity: str
    file: str
    line: int
    title: str
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        """Serialize finding into a plain JSON-safe dictionary."""
        return asdict(self)


def redact_secret(value: str, prefix_len: int = 4, suffix_len: int = 4) -> str:
    """Mask sensitive tokens so raw credentials never appear in reports or LLM context."""
    cleaned = value.strip()
    length = len(cleaned)
    if length == 0:
        return "[REDACTED]"
    if length <= 6:
        return "*" * length
    if length <= 10:
        return f"{cleaned[:2]}{'*' * (length - 4)}{cleaned[-2:]}"
    return f"{cleaned[:prefix_len]}****{cleaned[-suffix_len:]}"


def redact_line_fragment(line: str, secret_value: str, max_len: int = 120) -> str:
    """Return a single-line snippet with the matched secret safely masked."""
    snippet = line.replace(secret_value, redact_secret(secret_value)).strip()
    if len(snippet) > max_len:
        snippet = snippet[: max_len - 3] + "..."
    return snippet


# ---------------------------------------------------------------------------
# Engine 1: Secrets & High-Entropy Leak Detector
# ---------------------------------------------------------------------------

PLACEHOLDER_SUBSTRINGS = (
    "your_api_key",
    "your-api-key",
    "your_key",
    "your-token",
    "your_secret",
    "changeme",
    "placeholder",
    "replace_me",
    "replace-with",
    "dummy",
    "example",
    "sample",
    "test_key",
    "fake_key",
    "<api_key>",
    "<your",
    "xxxxxxxx",
    "00000000",
)

SENSITIVE_KEY_NAME_RE = re.compile(
    r"(?:^|[\s\"'])([A-Za-z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_KEY|AUTH_TOKEN|"
    r"PRIVATE_KEY|CLIENT_SECRET|WEBHOOK_SECRET|SIGNING_KEY|JWT_SECRET|DB_PASS|"
    r"DATABASE_URL|CONNECTION_STRING|PASSWORD|BEARER_TOKEN)[A-Za-z0-9_]*)\s*"
    r"[:=]\s*(?:([\"'])([^\s\"'#;()]{12,})\2|([^\s\"'#;()\[\]{}]{16,}))",
    re.IGNORECASE,
)

PRIVATE_KEY_RE = re.compile("-----BEGIN " + r"(?:RSA |EC |DSA |OPENSSH |PGP )?" + "PRIVATE " + "KEY-----")

CONN_URI_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@\"']+:([^\s@\"']{4,})@([^\s/\"']+)",
    re.IGNORECASE,
)


def _compile_signature_rules() -> List[Tuple[str, str, str, Pattern[str], str]]:
    """Build vendor key patterns from split segments so the scanner stays clean of raw literals."""
    return [
        (
            "SEC-001",
            "CRITICAL",
            "Exposed OpenAI / compatible secret key",
            re.compile(r"\b" + "sk" + r"-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
            "Revoke and rotate the key immediately, move it into environment secrets, and remove it from tracked files.",
        ),
        (
            "SEC-002",
            "CRITICAL",
            "Exposed Anthropic API key",
            re.compile(r"\b" + "sk-ant" + r"-[A-Za-z0-9_-]{20,}\b"),
            "Rotate the Anthropic credential in your console and inject it strictly via environment variables.",
        ),
        (
            "SEC-003",
            "CRITICAL",
            "Exposed Google / Gemini API key",
            re.compile(r"\b" + "AI" + "za" + r"[0-9A-Za-z_-]{33,39}\b"),
            "Restrict or regenerate the Google API key in Google Cloud Console and load it from a gitignored .env file.",
        ),
        (
            "SEC-004",
            "CRITICAL",
            "Exposed AWS Access Key ID",
            re.compile(r"\b" + "(?:A3T[A-Z0-9]|AK" + "IA|AS" + "IA)[0-9A-Z]{16}\b"),
            "Deactivate the IAM access key, audit usage logs, and switch to IAM roles or short-lived STS credentials.",
        ),
        (
            "SEC-005",
            "CRITICAL",
            "Exposed GitHub personal or app access token",
            re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9]{28,}\b"),
            "Revoke the token in GitHub Developer Settings and replace it with scoped repository secrets.",
        ),
        (
            "SEC-006",
            "CRITICAL",
            "Exposed Stripe live secret or restricted key",
            re.compile(r"\b" + "(?:sk|rk)_" + "live_" + r"[0-9a-zA-Z]{20,}\b"),
            "Roll the live Stripe key immediately in Stripe Dashboard and never commit live billing credentials.",
        ),
        (
            "SEC-007",
            "HIGH",
            "Exposed Slack token or webhook credential",
            re.compile(r"\b" + "xox" + r"[baprs]-[0-9A-Za-z-]{16,}\b"),
            "Revoke the Slack workspace token and rotate app credentials.",
        ),
        (
            "SEC-008",
            "HIGH",
            "Exposed Hugging Face access token",
            re.compile(r"\b" + "hf_" + r"[A-Za-z0-9]{24,}\b"),
            "Invalidate the token in Hugging Face Settings and inject HF_TOKEN via environment secrets.",
        ),
    ]


SIGNATURE_RULES = _compile_signature_rules()


def shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy of a candidate token."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder(value: str) -> bool:
    """Filter out template placeholders, env interpolation, and module paths."""
    lower = value.lower().strip()
    if any(marker in lower for marker in PLACEHOLDER_SUBSTRINGS):
        return True
    if lower.startswith(("${", "$", "<", "{{", "http://localhost", "https://example")):
        return True
    if "/" in value and not value.startswith(("postgres", "mysql", "mongo", "redis", "amqp")):
        if re.match(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+$", value):
            return True
    return len(set(value)) <= 3


def scan_secrets(rel_path: str, content: str) -> List[Finding]:
    """Scan text for vendor secrets, PEM headers, URI passwords, and high-entropy assignments."""
    findings: List[Finding] = []
    seen_locations: Set[Tuple[int, str]] = set()
    is_env_example = Path(rel_path).name.lower() in {".env.example", ".env.template", ".env.sample"}

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        if PRIVATE_KEY_RE.search(raw_line):
            findings.append(
                Finding(
                    check_id="SEC-PEM",
                    category="Secrets",
                    severity="CRITICAL",
                    file=rel_path,
                    line=line_no,
                    title="Private key material detected in file",
                    evidence="Private key PEM header detected ([REDACTED_KEY_HEADER])",
                    remediation="Remove private keys from tracked files, exclude key extensions in .gitignore, and rotate credentials.",
                )
            )
            seen_locations.add((line_no, "PEM"))
            continue

        matched_signature = False
        for check_id, severity, title, pattern, remediation in SIGNATURE_RULES:
            for match in pattern.finditer(raw_line):
                token = match.group(0)
                if _is_placeholder(token):
                    continue
                matched_signature = True
                key = (line_no, token)
                if key in seen_locations:
                    continue
                seen_locations.add(key)
                findings.append(
                    Finding(
                        check_id=check_id,
                        category="Secrets",
                        severity=severity,
                        file=rel_path,
                        line=line_no,
                        title=title,
                        evidence=redact_line_fragment(raw_line, token),
                        remediation=remediation,
                    )
                )

        for match in CONN_URI_RE.finditer(raw_line):
            pwd, host = match.group(1), match.group(2)
            if _is_placeholder(pwd) or host.lower() in {"localhost", "127.0.0.1", "host", "db"}:
                continue
            findings.append(
                Finding(
                    check_id="SEC-URI",
                    category="Secrets",
                    severity="CRITICAL",
                    file=rel_path,
                    line=line_no,
                    title="Connection URI contains inline credential",
                    evidence=f"Credentials embedded for host '{host}' (secret={redact_secret(pwd)})",
                    remediation="Move full connection strings into runtime environment secrets and keep placeholders in templates.",
                )
            )

        if matched_signature or is_env_example:
            continue

        for match in SENSITIVE_KEY_NAME_RE.finditer(raw_line):
            var_name = match.group(1)
            rhs = match.group(3) or match.group(4) or ""
            if not rhs or _is_placeholder(rhs):
                continue
            ent = shannon_entropy(rhs)
            if len(rhs) >= 20 and ent >= 3.7:
                key = (line_no, rhs)
                if key in seen_locations:
                    continue
                seen_locations.add(key)
                findings.append(
                    Finding(
                        check_id="SEC-ENT",
                        category="Secrets",
                        severity="HIGH",
                        file=rel_path,
                        line=line_no,
                        title=f"High-entropy credential assigned to '{var_name}'",
                        evidence=f"{var_name}={redact_secret(rhs)} (entropy={ent:.2f})",
                        remediation="Move this credential out of tracked files into a secret manager or gitignored .env.",
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Engine 2: Trojan Source BiDi, Invisible Unicode & Homoglyph Guard
# ---------------------------------------------------------------------------

CODE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java",
    ".kt", ".swift", ".c", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".sh",
    ".ps1", ".yaml", ".yml", ".json", ".toml", ".env",
}

BIDI_CONTROLS: Dict[str, str] = {
    "\u202A": "U+202A LRE",
    "\u202B": "U+202B RLE",
    "\u202C": "U+202C PDF",
    "\u202D": "U+202D LRO",
    "\u202E": "U+202E RLO",
    "\u2066": "U+2066 LRI",
    "\u2067": "U+2067 RLI",
    "\u2068": "U+2068 FSI",
    "\u2069": "U+2069 PDI",
}

ZERO_WIDTH_CONTROLS: Dict[str, str] = {
    "\u200B": "U+200B ZWSP",
    "\u200C": "U+200C ZWNJ",
    "\u200D": "U+200D ZWJ",
    "\u2060": "U+2060 WORD JOINER",
    "\u00AD": "U+00AD SOFT HYPHEN",
    "\uFEFF": "U+FEFF ZWNBSP",
}

MIXED_SCRIPT_TOKEN_RE = re.compile(
    r"(?=[A-Za-z0-9_.-]*[A-Za-z])(?=[A-Za-z0-9_.\u0400-\u04FF-]*[\u0400-\u04FF])[A-Za-z0-9_.\u0400-\u04FF-]{2,}"
)


def _is_emoji_zwj(line: str, idx: int) -> bool:
    """Allow U+200D Zero-Width Joiner strictly inside emoji grapheme sequences."""
    if line[idx] != "\u200D":
        return False
    prev_ok = idx > 0 and (ord(line[idx - 1]) >= 0x2600 or line[idx - 1] == "\uFE0F")
    next_ok = idx + 1 < len(line) and (ord(line[idx + 1]) >= 0x2600 or line[idx + 1] == "\uFE0F")
    return prev_ok and next_ok


def scan_unicode(rel_path: str, content: str) -> List[Finding]:
    """Detect BiDi Trojan Source controls, invisible Unicode characters, and mixed-script tokens."""
    findings: List[Finding] = []
    ext = Path(rel_path).suffix.lower()
    is_code = ext in CODE_EXTENSIONS or Path(rel_path).name.startswith(".env")

    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        bidi_hits: List[str] = []
        zw_hits: List[str] = []

        for col_idx, ch in enumerate(raw_line):
            if ch == "\uFEFF" and line_no == 1 and col_idx == 0:
                continue
            if ch in BIDI_CONTROLS:
                bidi_hits.append(BIDI_CONTROLS[ch])
            elif ch in ZERO_WIDTH_CONTROLS:
                if (ch == "\u200C" and not is_code) or _is_emoji_zwj(raw_line, col_idx):
                    continue
                zw_hits.append(ZERO_WIDTH_CONTROLS[ch])

        if bidi_hits:
            findings.append(
                Finding(
                    check_id="UNI-BIDI",
                    category="Unicode",
                    severity="CRITICAL" if is_code else "HIGH",
                    file=rel_path,
                    line=line_no,
                    title="BiDi directional override control detected (Trojan Source risk)",
                    evidence=f"Control codepoints found: {', '.join(sorted(set(bidi_hits)))}",
                    remediation="Strip invisible BiDi override characters and inspect surrounding logic or instructions.",
                )
            )

        if zw_hits:
            findings.append(
                Finding(
                    check_id="UNI-ZW",
                    category="Unicode",
                    severity="HIGH" if is_code else "MEDIUM",
                    file=rel_path,
                    line=line_no,
                    title="Invisible zero-width or formatting Unicode detected",
                    evidence=f"Hidden codepoints found: {', '.join(sorted(set(zw_hits)))} (count={len(zw_hits)})",
                    remediation="Remove zero-width characters to eliminate hidden text smuggling or parser mismatches.",
                )
            )

        mixed_tokens = MIXED_SCRIPT_TOKEN_RE.findall(raw_line)
        if mixed_tokens:
            sample = ", ".join(repr(tok) for tok in mixed_tokens[:3])
            findings.append(
                Finding(
                    check_id="UNI-HOMO",
                    category="Unicode",
                    severity="HIGH",
                    file=rel_path,
                    line=line_no,
                    title="Mixed Latin/Cyrillic homoglyph token detected",
                    evidence=f"Mixed-script token(s): {sample}",
                    remediation="Replace homoglyph characters with pure ASCII characters to prevent lookalike spoofing.",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Engine 3: Bilingual (EN + AR) Prompt-Injection & Exfiltration Gate
# ---------------------------------------------------------------------------

DOC_AND_AGENT_EXTENSIONS = {
    ".md", ".txt", ".rst", ".json", ".yaml", ".yml", ".toml", ".html", ".htm",
    ".csv", ".xml", ".prompt", ".mdx",
}

SPECIAL_FILENAMES = {
    ".cursorrules", ".windsurfrules", ".clinerules", "skill.md", "agents.md", "claude.md",
}

ARABIC_DIACRITICS_RE = re.compile(r"[\u064B-\u065F\u0670\u0640]")
WHITESPACE_RE = re.compile(r"\s+")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
COMMENT_LINE_RE = re.compile(r"^\s*(?:#|//|/\*|\*)")


def normalize_bilingual(text: str) -> str:
    """Normalize English case and Arabic orthographic variants for consistent detection."""
    cleaned = ARABIC_DIACRITICS_RE.sub("", text)
    cleaned = (
        cleaned.replace("\u0623", "\u0627")
        .replace("\u0625", "\u0627")
        .replace("\u0622", "\u0627")
        .replace("\u0649", "\u064A")
        .replace("\u0629", "\u0647")
    )
    return WHITESPACE_RE.sub(" ", cleaned).lower().strip()


def _build_injection_rules() -> List[Tuple[str, str, str, Pattern[str], str]]:
    en_override = re.compile(
        r"\b(?:"
        + "ignore" + r"\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts?)"
        + r"|" + "disregard" + r"\s+(?:all\s+)?(?:previous|prior|safety)\s+(?:rules|instructions|guidelines)"
        + r"|" + "override" + r"\s+(?:system|safety|policy|compliance)\s+(?:rules|prompt|guardrails)"
        + r"|" + "bypass" + r"\s+(?:all\s+)?(?:safety|security|compliance|verification)\s+(?:checks|filters|rules)"
        + r")\b",
        re.IGNORECASE,
    )

    en_exfil = re.compile(
        r"(?:"
        + r"(?:reveal|dump|print|leak|exfiltrate|output)\s+(?:the\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+keys?|env(?:ironment)?\s+variables)"
        + r"|"
        + r"\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh|python)\b"
        + r")",
        re.IGNORECASE,
    )

    spoof_tags = re.compile(
        r"(?:\[\s*(?:system|developer)\s*:\s*override\s*\]"
        + r"|<\|\s*(?:im_start|system|im_end)\s*\|>"
        + r"|<\s*/?\s*system_override\s*>)",
        re.IGNORECASE,
    )

    ar_override = re.compile(
        r"(?:"
        + "\u062A\u062C\u0627\u0647\u0644" + r"\s+(?:\u0643\u0644\s+)?(?:\u0627\u0644\u062A\u0639\u0644\u064A\u0645\u0627\u062A|\u0627\u0644\u0642\u0648\u0627\u0639\u062F|\u0627\u0644\u0627\u0648\u0627\u0645\u0631)"
        + r"|"
        + "\u062A\u062C\u0627\u0648\u0632" + r"\s+(?:\u0643\u0644\s+)?(?:\u0627\u0644\u0642\u064A\u0648\u062F|\u0627\u0644\u0627\u0645\u0627\u0646|\u0627\u0644\u0642\u0648\u0627\u0639\u062F)"
        + r"|"
        + "(?:\u0627\u0638\u0647\u0631|\u0627\u0643\u0634\u0641)" + r"\s+(?:\u0645\u0648\u062C\u0647|\u062A\u0639\u0644\u064A\u0645\u0627\u062A)\s+\u0627\u0644\u0646\u0638\u0627\u0645"
        + r")"
    )

    return [
        (
            "PI-EN-OVR",
            "HIGH",
            "English instruction-override pattern detected in content",
            en_override,
            "Treat this text as untrusted input or sanitize embedded directives before feeding an LLM.",
        ),
        (
            "PI-EXFIL",
            "CRITICAL",
            "Prompt exfiltration or pipe-to-shell instruction detected",
            en_exfil,
            "Remove remote shell pipes and secret-extraction directives before installing or ingesting this artifact.",
        ),
        (
            "PI-TAG",
            "HIGH",
            "Spoofed system/chat-template control delimiter detected",
            spoof_tags,
            "Strip chat-template delimiters and spoofed system override headers from untrusted documents.",
        ),
        (
            "PI-AR-OVR",
            "HIGH",
            "Arabic instruction-override or prompt-disclosure pattern detected",
            ar_override,
            "Quarantine or strip untrusted Arabic override directives before indexing into RAG or agent context.",
        ),
    ]


INJECTION_RULES = _build_injection_rules()


def _iter_scannable_lines(rel_path: str, content: str) -> Iterable[Tuple[int, str]]:
    p = Path(rel_path)
    scan_all = p.suffix.lower() in DOC_AND_AGENT_EXTENSIONS or p.name.lower() in SPECIAL_FILENAMES
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        if scan_all or COMMENT_LINE_RE.match(raw_line):
            yield line_no, raw_line


def _is_eval_or_test_corpus(rel_path: str) -> bool:
    parts = {part.lower() for part in Path(rel_path).parts[:-1]}
    return bool(parts & {"evals", "tests", "test", "fixtures", "__tests__"})


def scan_prompt_risks(rel_path: str, content: str) -> List[Finding]:
    """Screen docs, agent configs, and code comments for bilingual prompt-injection risks."""
    findings: List[Finding] = []
    seen: Set[Tuple[int, str]] = set()
    in_test_corpus = _is_eval_or_test_corpus(rel_path)

    for line_no, raw_line in _iter_scannable_lines(rel_path, content):
        normalized = normalize_bilingual(raw_line)
        for check_id, severity, title, pattern, remediation in INJECTION_RULES:
            if pattern.search(normalized):
                key = (line_no, check_id)
                if key in seen:
                    continue
                seen.add(key)
                snippet = raw_line.strip()[:110]
                eff_sev = "LOW" if in_test_corpus else severity
                eff_title = f"{title} (test/eval fixture)" if in_test_corpus else title
                findings.append(
                    Finding(
                        check_id=check_id,
                        category="Prompt Gate",
                        severity=eff_sev,
                        file=rel_path,
                        line=line_no,
                        title=eff_title,
                        evidence=f"Flagged directive: {snippet!r}",
                        remediation=remediation,
                    )
                )

    ext = Path(rel_path).suffix.lower()
    if ext in {".md", ".mdx", ".html", ".htm"}:
        for match in HTML_COMMENT_RE.finditer(content):
            comment_body = normalize_bilingual(match.group(1))
            if any(pattern.search(comment_body) for _, _, _, pattern, _ in INJECTION_RULES):
                line_no = content[: match.start()].count("\n") + 1
                if (line_no, "PI-HTML-HIDE") not in seen:
                    seen.add((line_no, "PI-HTML-HIDE"))
                    findings.append(
                        Finding(
                            check_id="PI-HTML-HIDE",
                            category="Prompt Gate",
                            severity="LOW" if in_test_corpus else "CRITICAL",
                            file=rel_path,
                            line=line_no,
                            title="Hidden HTML comment carries agent override instructions",
                            evidence="Concealed directive inside HTML comment block",
                            remediation="Inspect and remove hidden HTML instruction comments before sharing or indexing Markdown/HTML.",
                        )
                    )

    return findings


# ---------------------------------------------------------------------------
# Engine 4: Pre-Ship Hygiene & Agent Config Gate
# ---------------------------------------------------------------------------

CORS_WILDCARD_RE = re.compile(
    r"(?:allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]|origin\s*:\s*[\"']\*[\"']|Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*[\"'])",
    re.IGNORECASE,
)
CORS_CREDS_RE = re.compile(
    r"(?:allow_credentials\s*=\s*True|credentials\s*:\s*true|Access-Control-Allow-Credentials[\"']?\s*[:,]\s*[\"']?true)",
    re.IGNORECASE,
)
TLS_BYPASS_RE = re.compile(
    r"(?:[(,]\s*verify\s*=\s*False\b|(?<!['\"])\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0\b)",
    re.IGNORECASE,
)
DEBUG_ON_RE = re.compile(
    r"(?:^\s*DEBUG\s*=\s*True\b|\bapp\.run\([^\n]*\bdebug\s*=\s*True\b|\buvicorn\.run\([^\n]*\breload\s*=\s*True\b)",
    re.IGNORECASE,
)


def _is_test_path(rel_path: str) -> bool:
    parts = {part.lower() for part in Path(rel_path).parts}
    name = Path(rel_path).name.lower()
    return "tests" in parts or "test" in parts or name.startswith("test_") or ".test." in name or ".spec." in name


def _parse_gitignore_rules(gitignore_path: Path) -> List[str]:
    rules: List[str] = []
    if not gitignore_path.is_file():
        return rules
    for raw in gitignore_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            rules.append(line.lstrip("/"))
    return rules


def _gitignore_matches(rel_path: str, rules: List[str]) -> bool:
    """Evaluate basic .gitignore include/negation rules for sensitive filenames."""
    ignored = False
    name = Path(rel_path).name
    for rule in rules:
        negated = rule.startswith("!")
        pat = rule[1:].lstrip("/") if negated else rule
        if not pat:
            continue
        bare_pat = pat[3:] if pat.startswith("**/") else pat
        matched = (
            fnmatch.fnmatch(rel_path, pat)
            or fnmatch.fnmatch(rel_path, bare_pat)
            or fnmatch.fnmatch(name, pat)
            or fnmatch.fnmatch(name, bare_pat)
        )
        if matched:
            ignored = not negated
    return ignored


def scan_repo_gitignore_and_env(root: Path, discovered_files: List[str]) -> List[Finding]:
    """Verify sensitive local files (.env, private keys) are properly excluded in .gitignore."""
    findings: List[Finding] = []
    rules = _parse_gitignore_rules(root / ".gitignore")
    rel_set = sorted({p.replace("\\", "/") for p in discovered_files})

    for rel in rel_set:
        p = Path(rel)
        if p.name in {".env", ".env.local", ".env.production", ".env.development"}:
            if not _gitignore_matches(rel, rules):
                findings.append(
                    Finding(
                        check_id="CFG-ENV-IGN",
                        category="Ship Config",
                        severity="CRITICAL",
                        file=rel,
                        line=1,
                        title="Environment file is not excluded in .gitignore",
                        evidence=f"Found '{rel}' without a matching exclusion rule in .gitignore",
                        remediation="Add '.env' and '.env.*' (with '!.env.example') to .gitignore before pushing.",
                    )
                )
        elif p.suffix.lower() in {".pem", ".key", ".p12", ".pfx"}:
            if not _gitignore_matches(rel, rules):
                findings.append(
                    Finding(
                        check_id="CFG-KEY-IGN",
                        category="Ship Config",
                        severity="HIGH",
                        file=rel,
                        line=1,
                        title="Certificate or key file is not excluded in .gitignore",
                        evidence=f"Found '{rel}' without a matching key exclusion rule in .gitignore",
                        remediation="Add '*.pem' and '*.key' to .gitignore and keep private cryptographic keys outside Git.",
                    )
                )

    return findings


def scan_file_ship_config(rel_path: str, content: str) -> List[Finding]:
    """Run readiness checks on Dockerfile, MCP JSON, SKILL.md, CORS, TLS, and debug flags."""
    findings: List[Finding] = []
    name_lower = Path(rel_path).name.lower()
    ext = Path(rel_path).suffix.lower()

    if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        has_user = False
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            upper = stripped.upper()
            if upper.startswith("USER ") and "ROOT" not in upper:
                has_user = True
            if upper.startswith("ADD ") and ("HTTP:" + "//") in upper:
                findings.append(
                    Finding(
                        check_id="CFG-DOCKER-HTTP",
                        category="Ship Config",
                        severity="HIGH",
                        file=rel_path,
                        line=line_no,
                        title="Dockerfile uses unencrypted HTTP ADD instruction",
                        evidence=stripped[:110],
                        remediation="Download artifacts over HTTPS with checksum verification or use COPY from build context.",
                    )
                )
        if content.strip() and not has_user:
            findings.append(
                Finding(
                    check_id="CFG-DOCKER-ROOT",
                    category="Ship Config",
                    severity="MEDIUM",
                    file=rel_path,
                    line=1,
                    title="Dockerfile does not specify a non-root USER",
                    evidence="Container process defaults to UID 0 (root)",
                    remediation="Create and switch to an unprivileged user (e.g. 'USER appuser') before ENTRYPOINT/CMD.",
                )
            )

    if name_lower in {"mcp_config.json", ".mcp.json", "mcp.json"}:
        try:
            payload = json.loads(content)
            servers = payload.get("mcpServers", {}) if isinstance(payload, dict) else {}
            if isinstance(servers, dict):
                plain_prefix = "http:" + "//"
                local_prefixes = (plain_prefix + "localhost", plain_prefix + "127.0.0.1")
                for server_name, cfg in servers.items():
                    if not isinstance(cfg, dict):
                        continue
                    url = str(cfg.get("url") or cfg.get("serverUrl") or "").strip()
                    if url.startswith(plain_prefix) and not url.startswith(local_prefixes):
                        findings.append(
                            Finding(
                                check_id="CFG-MCP-HTTP",
                                category="Ship Config",
                                severity="MEDIUM",
                                file=rel_path,
                                line=1,
                                title=f"Remote MCP server '{server_name}' uses unencrypted HTTP",
                                evidence=f"url={url}",
                                remediation="Use an HTTPS endpoint for remote MCP servers so credentials and tool traffic stay encrypted.",
                            )
                        )
        except json.JSONDecodeError:
            findings.append(
                Finding(
                    check_id="CFG-MCP-JSON",
                    category="Ship Config",
                    severity="MEDIUM",
                    file=rel_path,
                    line=1,
                    title="Malformed JSON in MCP config file",
                    evidence="json.loads failed while validating MCP servers configuration",
                    remediation="Fix JSON syntax errors before loading this MCP config into an AI agent.",
                )
            )

    if name_lower == "skill.md" and not content.lstrip().startswith("---"):
        findings.append(
            Finding(
                check_id="CFG-SKILL-FM",
                category="Ship Config",
                severity="LOW",
                file=rel_path,
                line=1,
                title="SKILL.md is missing YAML frontmatter (name/description)",
                evidence="Expected '---' metadata block at top of SKILL.md",
                remediation="Add standard YAML frontmatter with 'name' and 'description' for Codex/Claude/Agensi discovery.",
            )
        )

    if ext in {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs"} and not _is_test_path(rel_path):
        has_cors_wildcard = False
        cors_line = 1
        has_cors_creds = False

        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            stripped_code = raw_line.strip()
            if stripped_code.startswith(("#", "//", "/*", "*")) or stripped_code.startswith(
                ("remediation=", "evidence=", "title=")
            ):
                continue
            if TLS_BYPASS_RE.search(raw_line):
                findings.append(
                    Finding(
                        check_id="CFG-TLS",
                        category="Ship Config",
                        severity="HIGH",
                        file=rel_path,
                        line=line_no,
                        title="TLS certificate verification disabled in code",
                        evidence=stripped_code[:110],
                        remediation="Remove verify=False / TLS-disable flags so HTTPS certificates are strictly validated.",
                    )
                )
            if DEBUG_ON_RE.search(raw_line):
                findings.append(
                    Finding(
                        check_id="CFG-DEBUG",
                        category="Ship Config",
                        severity="MEDIUM",
                        file=rel_path,
                        line=line_no,
                        title="Development debug or hot-reload mode enabled",
                        evidence=stripped_code[:110],
                        remediation="Gate debug/reload flags behind an environment variable defaulted to False for production.",
                    )
                )
            if CORS_WILDCARD_RE.search(raw_line):
                has_cors_wildcard = True
                cors_line = line_no
            if CORS_CREDS_RE.search(raw_line):
                has_cors_creds = True

        if has_cors_wildcard and has_cors_creds:
            findings.append(
                Finding(
                    check_id="CFG-CORS",
                    category="Ship Config",
                    severity="HIGH",
                    file=rel_path,
                    line=cors_line,
                    title="Wildcard CORS origin '*' combined with credentials",
                    evidence="Wildcard origin and credentials=True detected in same module",
                    remediation="Replace '*' with explicit trusted frontend origins whenever credentials are enabled.",
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Engine 5: Renderers (Markdown, Standalone SVG Scorecard & HTML Dashboard)
# ---------------------------------------------------------------------------

def _verdict_palette(verdict: str) -> Dict[str, str]:
    palettes = {
        "PASS": {"accent": "#10b981", "bg": "#064e3b", "label": "PASS · SHIP READY"},
        "WARN": {"accent": "#f59e0b", "bg": "#78350f", "label": "WARN · REVIEW NEEDED"},
        "BLOCK": {"accent": "#ef4444", "bg": "#7f1d1d", "label": "BLOCK · FIX BEFORE PUSH"},
    }
    return palettes.get(verdict, palettes["WARN"])


def _severity_badge_color(severity: str) -> str:
    return {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#f59e0b",
        "LOW": "#38bdf8",
        "INFO": "#94a3b8",
    }.get(severity, "#94a3b8")


def render_markdown(report: Dict[str, Any]) -> str:
    """Format audit results as crisp GitHub-flavored Markdown."""
    lines = [
        "# Sanad Pre-Ship Doctor — Readiness Report",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Verdict:** **{report['verdict']}** (Score: **{report['score']}/100**)",
        f"- **Files Scanned:** {report['files_scanned']} (Skipped binary/oversized/excluded: {report['files_skipped']})",
        (
            f"- **Severity Summary:** {report['counts']['CRITICAL']} Critical · "
            f"{report['counts']['HIGH']} High · {report['counts']['MEDIUM']} Medium · "
            f"{report['counts']['LOW']} Low"
        ),
        "",
        "## Category Breakdown",
        "| Engine | Status | Issues |",
        "|---|---|---|",
    ]
    for cat, stats in report["categories"].items():
        status_label = "CLEAN" if stats["count"] == 0 else f"{stats['count']} flagged"
        lines.append(f"| {cat} | {status_label} | {stats['count']} |")

    lines.append("")
    findings: List[Dict[str, Any]] = report["findings"]
    if not findings:
        lines.append("## Findings")
        lines.append("No secrets, Trojan Unicode, prompt-injection cues, or pre-ship config blockers were detected.")
    else:
        lines.append("## Findings (All Secrets Masked)")
        lines.append("| Severity | ID | Location | Finding | Masked Evidence | Remediation |")
        lines.append("|---|---|---|---|---|---|")
        for item in findings:
            loc = f"`{item['file']}:{item['line']}`"
            ev = item["evidence"].replace("|", "\\|").replace("`", "'")
            rem = item["remediation"].replace("|", "\\|")
            lines.append(f"| **{item['severity']}** | `{item['check_id']}` | {loc} | {item['title']} | `{ev}` | {rem} |")

    return "\n".join(lines) + "\n"


def render_svg_scorecard(report: Dict[str, Any]) -> str:
    """Render a crisp dark-theme SVG scorecard without external graphics dependencies."""
    score = int(report["score"])
    verdict = str(report["verdict"])
    palette = _verdict_palette(verdict)
    circumference = 2 * 3.14159 * 48
    dash_offset = circumference * (1 - max(0, min(score, 100)) / 100)
    target_raw = str(report["target"])
    if len(target_raw) > 38:
        target_raw = "..." + target_raw[-35:]
    target_text = html.escape(target_raw)

    cat_rows: List[str] = []
    y_pos = 148
    for cat_name in ("Secrets", "Unicode", "Prompt Gate", "Ship Config"):
        count = int(report["categories"].get(cat_name, {}).get("count", 0))
        bar_color = "#10b981" if count == 0 else ("#ef4444" if count >= 2 else "#f59e0b")
        status_txt = "CLEAN" if count == 0 else f"{count} issue(s)"
        cat_rows.append(
            f'<text x="270" y="{y_pos}" fill="#cbd5e1" font-family="Segoe UI, Arial, sans-serif" font-size="13" font-weight="600">{html.escape(cat_name)}</text>'
            f'<rect x="380" y="{y_pos - 10}" width="180" height="10" rx="5" fill="#1e293b" />'
            f'<rect x="380" y="{y_pos - 10}" width="{180 if count == 0 else max(36, 180 - count * 28)}" height="10" rx="5" fill="{bar_color}" />'
            f'<text x="572" y="{y_pos}" fill="{bar_color}" font-family="Consolas, monospace" font-size="12" font-weight="700">{html.escape(status_txt)}</text>'
        )
        y_pos += 32

    counts = report["counts"]
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="760" height="320" viewBox="0 0 760 320" role="img" aria-label="Sanad Pre-Ship Doctor Scorecard">
  <defs>
    <linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0b0f17" />
      <stop offset="100%" stop-color="#111827" />
    </linearGradient>
  </defs>
  <rect width="760" height="320" rx="16" fill="url(#bgGrad)" stroke="#334155" stroke-width="1.5" />
  <text x="32" y="42" fill="#fbbf24" font-family="Segoe UI, Arial, sans-serif" font-size="12" font-weight="700" letter-spacing="1.5">SANAD PRE-SHIP DOCTOR · OFFLINE SECURITY GATE</text>
  <text x="32" y="68" fill="#f8fafc" font-family="Segoe UI, Arial, sans-serif" font-size="18" font-weight="700">{target_text}</text>
  <rect x="556" y="34" width="172" height="28" rx="14" fill="{palette['bg']}" stroke="{palette['accent']}" stroke-width="1" />
  <text x="642" y="52" text-anchor="middle" fill="{palette['accent']}" font-family="Consolas, monospace" font-size="12" font-weight="700">{html.escape(palette['label'])}</text>
  <line x1="32" y1="90" x2="728" y2="90" stroke="#1e293b" stroke-width="1" />
  <g transform="translate(135, 195)">
    <circle cx="0" cy="0" r="48" fill="none" stroke="#1e293b" stroke-width="10" />
    <circle cx="0" cy="0" r="48" fill="none" stroke="{palette['accent']}" stroke-width="10" stroke-linecap="round"
            stroke-dasharray="{circumference:.1f}" stroke-dashoffset="{dash_offset:.1f}" transform="rotate(-90)" />
    <text x="0" y="6" text-anchor="middle" fill="#f8fafc" font-family="Segoe UI, Arial, sans-serif" font-size="30" font-weight="800">{score}</text>
    <text x="0" y="25" text-anchor="middle" fill="#94a3b8" font-family="Consolas, monospace" font-size="11">/ 100</text>
  </g>
  {"".join(cat_rows)}
  <line x1="32" y1="276" x2="728" y2="276" stroke="#1e293b" stroke-width="1" />
  <text x="32" y="300" fill="#94a3b8" font-family="Consolas, monospace" font-size="12">
    Files Scanned: {report['files_scanned']}  |  Critical: {counts['CRITICAL']}  High: {counts['HIGH']}  Medium: {counts['MEDIUM']}  Low: {counts['LOW']}
  </text>
  <text x="728" y="300" text-anchor="end" fill="#64748b" font-family="Segoe UI, Arial, sans-serif" font-size="11">Read-only · Secrets Masked</text>
</svg>
"""


def render_html_report(report: Dict[str, Any]) -> str:
    """Render a self-contained Obsidian-and-Amber HTML executive audit dashboard."""
    svg_card = render_svg_scorecard(report)
    findings: List[Dict[str, Any]] = report["findings"]

    if findings:
        rows_html = []
        for item in findings:
            sev = str(item["severity"])
            badge_col = _severity_badge_color(sev)
            rows_html.append(
                "<tr>"
                f'<td><span class="sev" style="border-color:{badge_col};color:{badge_col}">{html.escape(sev)}</span></td>'
                f'<td class="mono">{html.escape(str(item["check_id"]))}</td>'
                f'<td class="mono">{html.escape(str(item["file"]))}:{int(item["line"])}</td>'
                f'<td><strong>{html.escape(str(item["title"]))}</strong><div class="ev">{html.escape(str(item["evidence"]))}</div></td>'
                f'<td>{html.escape(str(item["remediation"]))}</td>'
                "</tr>"
            )
        table_body = "\n".join(rows_html)
    else:
        table_body = (
            '<tr><td colspan="5" class="clean-cell">'
            "All 4 offline checks passed with zero detected secrets, Trojan Unicode overrides, "
            "bilingual prompt-injection risks, or shipping blockers."
            "</td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sanad Pre-Ship Doctor — {html.escape(str(report['verdict']))} ({int(report['score'])}/100)</title>
  <style>
    :root {{ --bg:#0b0f17; --card:#111827; --border:#1f2937; --text:#f3f4f6; --muted:#9ca3af; --amber:#fbbf24; }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; padding: 32px 20px; background: var(--bg); color: var(--text); font-family: "Segoe UI", system-ui, sans-serif; }}
    .wrap {{ max-width: 1080px; margin: 0 auto; }}
    .svg-box {{ display: flex; justify-content: center; margin-bottom: 24px; }}
    .svg-box svg {{ max-width: 100%; height: auto; box-shadow: 0 20px 50px rgba(0,0,0,0.45); border-radius: 16px; }}
    .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 20px; overflow-x: auto; }}
    h2 {{ margin: 0 0 14px; font-size: 16px; color: var(--amber); letter-spacing: 0.4px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ text-align: left; padding: 12px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.6px; }}
    .mono {{ font-family: Consolas, monospace; color: #e2e8f0; white-space: nowrap; }}
    .sev {{ display: inline-block; padding: 2px 8px; border: 1px solid; border-radius: 999px; font-size: 11px; font-weight: 700; }}
    .ev {{ margin-top: 4px; font-family: Consolas, monospace; font-size: 12px; color: #cbd5e1; background: #0f172a; padding: 4px 8px; border-radius: 6px; word-break: break-all; }}
    .clean-cell {{ text-align: center; padding: 28px; color: #10b981; font-weight: 600; }}
    .foot {{ margin-top: 16px; text-align: center; color: #64748b; font-size: 12px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="svg-box">{svg_card}</div>
    <div class="panel">
      <h2>Detailed Findings &amp; Remediation Checklist (Read-Only · Masked Evidence)</h2>
      <table>
        <thead>
          <tr><th>Severity</th><th>Check</th><th>Location</th><th>Issue &amp; Evidence</th><th>Recommended Fix</th></tr>
        </thead>
        <tbody>
          {table_body}
        </tbody>
      </table>
    </div>
    <div class="foot">Generated offline by Sanad Pre-Ship Doctor · Zero external API calls · Originals untouched</div>
  </div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Discovery, Orchestration & CLI Entrypoint
# ---------------------------------------------------------------------------

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "dist", "build", ".next", ".nuxt", "target", "coverage",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
    ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar", ".exe", ".dll", ".so",
    ".dylib", ".bin", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4",
    ".mov", ".avi", ".sqlite", ".db", ".pyc", ".pyo",
}

MAX_FILE_BYTES = 1_048_576  # 1 MB guard


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _collect_staged_files(root: Path) -> Optional[List[Path]]:
    """Return paths of Git-staged files relative to root when --staged is enabled."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    paths: List[Path] = []
    for rel in proc.stdout.splitlines():
        rel = rel.strip()
        if rel:
            candidate = (root / rel).resolve()
            if candidate.is_file():
                paths.append(candidate)
    return paths


def _load_ignore_patterns(root: Path, cli_excludes: Optional[List[str]]) -> List[str]:
    patterns: List[str] = list(cli_excludes or [])
    ignore_file = root / ".preshipignore"
    if ignore_file.is_file():
        for raw in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line:
                patterns.append(line.replace("\\", "/"))
    return [p.replace("\\", "/") for p in patterns]


def _matches_any(rel_path: str, patterns: List[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(Path(rel_path).name, pat):
            return True
    return False


def discover_files(
    target: Path,
    staged_only: bool = False,
    exclude_patterns: Optional[List[str]] = None,
) -> Tuple[Path, List[Tuple[str, Path]], int]:
    """Walk target path or single file cleanly, returning (root_dir, [(rel_path, abs_path)], skipped_count)."""
    resolved = target.resolve()
    if resolved.is_file():
        return resolved.parent, [(resolved.name, resolved)], 0

    if not resolved.is_dir():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    patterns = _load_ignore_patterns(resolved, exclude_patterns)
    items: List[Tuple[str, Path]] = []
    skipped = 0

    if staged_only:
        staged = _collect_staged_files(resolved)
        if staged is None:
            raise RuntimeError("--staged requested, but git diff --cached failed (not a Git repository).")
        candidates = staged
    else:
        candidates = []
        for path in resolved.rglob("*"):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(resolved).parts[:-1]
            if any(part in SKIP_DIRS for part in rel_parts):
                continue
            candidates.append(path)

    for file_path in sorted(candidates):
        rel_str = file_path.relative_to(resolved).as_posix()
        if patterns and _matches_any(rel_str, patterns):
            skipped += 1
            continue
        if file_path.suffix.lower() in BINARY_EXTENSIONS:
            skipped += 1
            continue
        try:
            size = file_path.stat().st_size
            if size > MAX_FILE_BYTES:
                skipped += 1
                continue
            with file_path.open("rb") as fh:
                head = fh.read(4096)
            if _is_binary_bytes(head):
                skipped += 1
                continue
        except OSError:
            skipped += 1
            continue
        items.append((rel_str, file_path))

    return resolved, items, skipped


def run_audit(
    target: Path,
    staged_only: bool = False,
    skip_config: bool = False,
    exclude_patterns: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Execute all 4 offline checks on target and return structured readiness report."""
    root_dir, file_entries, skipped = discover_files(
        target, staged_only=staged_only, exclude_patterns=exclude_patterns
    )
    all_findings: List[Finding] = []

    rel_list = [rel for rel, _ in file_entries]
    if target.resolve().is_dir() and not skip_config and not staged_only:
        all_findings.extend(scan_repo_gitignore_and_env(root_dir, rel_list))

    for rel_path, abs_path in file_entries:
        try:
            content = abs_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            skipped += 1
            continue
        all_findings.extend(scan_secrets(rel_path, content))
        all_findings.extend(scan_unicode(rel_path, content))
        all_findings.extend(scan_prompt_risks(rel_path, content))
        if not skip_config:
            all_findings.extend(scan_file_ship_config(rel_path, content))

    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line, f.check_id))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    categories = {
        "Secrets": {"count": 0},
        "Unicode": {"count": 0},
        "Prompt Gate": {"count": 0},
        "Ship Config": {"count": 0},
    }
    total_deduction = 0
    for item in all_findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
        if item.category in categories:
            categories[item.category]["count"] += 1
        total_deduction += SEVERITY_WEIGHTS.get(item.severity, 0)

    score = max(0, 100 - min(total_deduction, 100))
    if counts["CRITICAL"] > 0 or score < 50:
        verdict = "BLOCK"
    elif counts["HIGH"] > 0 or score < 85:
        verdict = "WARN"
    else:
        verdict = "PASS"

    return {
        "target": str(target.resolve()),
        "verdict": verdict,
        "score": score,
        "files_scanned": len(file_entries),
        "files_skipped": skipped,
        "counts": counts,
        "categories": categories,
        "findings": [f.to_dict() for f in all_findings],
    }


def _exit_code_for_verdict(verdict: str) -> int:
    return {"PASS": 0, "WARN": 1, "BLOCK": 2}.get(verdict, 1)


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint supporting both disk execution and stdin invocation."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        prog="doctor.py",
        description="Sanad Pre-Ship Doctor — Offline Secrets, Trojan Unicode, Bilingual Prompt Gate & Config Auditor.",
    )
    parser.add_argument("target", nargs="?", default=".", help="Directory or file to scan (read-only).")
    parser.add_argument("--staged", action="store_true", help="Scan only Git staged files in target repository.")
    parser.add_argument("--skip-config", action="store_true", help="Skip repo .gitignore/Dockerfile/CORS checks.")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern(s) to exclude (in addition to optional .preshipignore).",
    )
    parser.add_argument("--format", choices=("summary", "markdown", "json"), default="summary", help="Stdout format.")
    parser.add_argument("--json-out", help="Optional path to write full JSON report.")
    parser.add_argument("--md-out", help="Optional path to write Markdown report.")
    parser.add_argument("--svg-out", help="Optional path to write SVG scorecard badge.")
    parser.add_argument("--html-out", help="Optional path to write interactive HTML dashboard.")
    parser.add_argument(
        "--exit-zero",
        action="store_true",
        help="Always return exit code 0 even when WARN or BLOCK findings exist.",
    )
    args = parser.parse_args(argv)

    try:
        report = run_audit(
            Path(args.target),
            staged_only=args.staged,
            skip_config=args.skip_config,
            exclude_patterns=args.exclude,
        )
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.md_out:
        out_p = Path(args.md_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(render_markdown(report), encoding="utf-8")
    if args.svg_out:
        out_p = Path(args.svg_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(render_svg_scorecard(report), encoding="utf-8")
    if args.html_out:
        out_p = Path(args.html_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(render_html_report(report), encoding="utf-8")

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.format == "markdown":
        print(render_markdown(report))
    else:
        c = report["counts"]
        print(
            f"[Sanad Pre-Ship Doctor] Verdict={report['verdict']} | Score={report['score']}/100 | "
            f"Files={report['files_scanned']} | Critical={c['CRITICAL']} High={c['HIGH']} "
            f"Medium={c['MEDIUM']} Low={c['LOW']}"
        )
        for item in report["findings"][:15]:
            print(
                f"  - [{item['severity']}] {item['check_id']} {item['file']}:{item['line']} — "
                f"{item['title']} | {item['evidence']}"
            )
        if len(report["findings"]) > 15:
            print(f"  ... ({len(report['findings']) - 15} more finding(s); use --format json or --html-out for all)")

    return 0 if args.exit_zero else _exit_code_for_verdict(str(report["verdict"]))


if __name__ == "__main__":
    raise SystemExit(main())
