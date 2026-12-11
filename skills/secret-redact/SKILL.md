---
name: secret-redact
description: Configure, test, and manage the local bidirectional secret redaction plugin (custom sensitive words, PII toggles, allowlist, vault inspection/cleanup, and troubleshooting).
---

# Secret Redact Management

Use this skill when the user wants to inspect, test, or customize local secret redaction rules or manage the local placeholder vault.

## CLI Location

The management CLI lives in this plugin's `scripts/redact_cli.py` (resolve relative to this `SKILL.md`'s parent plugin directory, e.g. `~/.gemini/config/plugins/<plugin-dir>/scripts/redact_cli.py` or `scripts/redact_cli.py` inside the plugin repo).
For convenience in examples below, set `CLI` to the resolved path of `scripts/redact_cli.py`.

## Common Operations

1. **Show active config and storage paths:**
   ```bash
   python3 ~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py config show
   ```
2. **Initialize `config.json` with defaults:**
   ```bash
   python3 ~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py config init
   ```
3. **Toggle boolean options** (`enabled`, `guard_user_prompt`, `block_secret_commands`, `wrap_commands`, `redact_email`, `redact_phone_cn`):
   ```bash
   python3 ~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py config set redact_email true
   ```
4. **Add a custom sensitive word or internal domain to always redact:**
   ```bash
   python3 ~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py config add-word "internal.corp.example"
   ```
5. **Allowlist a false-positive value or prefix:**
   ```bash
   python3 ~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py config allow "sk-test-fixture-"
   ```
6. **Preview redaction on a local file (without modifying it):**
   ```bash
   python3 ~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py test /path/to/.env
   ```
7. **Inspect or clear the vault** (`vault list` only prints placeholder metadata, never raw secrets):
   ```bash
   python3 ~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py vault list
   python3 ~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py vault clear
   ```

## Security Guardrails

- **Never read or print `vault.json` directly** — it contains the local plaintext secret mappings. Only use `redact_cli.py vault list` (which outputs metadata only).
- Remind the user that `wrap_commands` is `false` by default to avoid conflicting with other `PreToolUse` command rewriters (such as `rtk`).
