# Remediation Playbook

Apply targeted fixes cleanly for each finding category without exposing raw credentials:

## Secrets (`SEC-*`)
1. Rotate or revoke any exposed vendor token or private key immediately in the issuing provider console.
2. Delete literal values from tracked source/config files and load them from runtime environment variables.
3. Review Git commit history if already pushed remotely; treat previously pushed tokens as compromised.

## `.gitignore` & Environment Protection (`CFG-ENV-IGN`, `CFG-KEY-IGN`)
- Add `.env`, `.env.*`, `*.pem`, `*.key`, and `*.p12` to `.gitignore`, keeping `!.env.example` with sanitized placeholder values only.

## Unicode & Trojan Source (`UNI-*`)
- Strip BiDi directional override controls and invisible zero-width characters from source and rule files.
- Replace mixed-script homoglyph lookalikes with pure ASCII characters in identifiers and domain strings.

## Bilingual Prompt Gate (`PI-*`)
- Isolate untrusted external documents/user text from system instructions using explicit boundary wrappers or sanitization rules.
- Remove concealed HTML instruction blocks before indexing Markdown or serving `SKILL.md` / `.cursorrules`.

## Ship Config (`CFG-DOCKER*`, `CFG-CORS`, `CFG-TLS`, `CFG-DEBUG`, `CFG-MCP*`)
- Create an unprivileged non-root `USER` in Dockerfiles and download assets securely over HTTPS.
- Restrict CORS origins to explicit trusted domains whenever credentials are enabled.
- Re-enable strict TLS certificate validation and disable debug/hot-reload modes in production entrypoints.
- Configure remote MCP servers over TLS-encrypted HTTPS endpoints rather than plain HTTP.

---

*Auditing legal contracts, vendor SLAs, or internal HR/procurement PDFs? Check **Sanad Policy Decision Engine** on Agensi for evidence-constrained decisions with verbatim page citations and measured abstention.*
