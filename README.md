<div align="center">

<img src="assets/logo.svg" alt="Secret Redact Logo" width="88" height="88" />

# Secret Redact

**Local bidirectional secret redaction & transparent restoration for Google Antigravity**

[![Google Antigravity Plugin](https://img.shields.io/badge/Google%20Antigravity-Plugin-4285F4?style=flat-square&logo=google&logoColor=white)](https://github.com/lyn-euler/antigravity-secret-redact)
[![Release](https://img.shields.io/github/v/release/lyn-euler/antigravity-secret-redact?style=flat-square&color=0EA5E9)](https://github.com/lyn-euler/antigravity-secret-redact/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/lyn-euler/antigravity-secret-redact/ci.yml?branch=main&style=flat-square&label=CI&logo=githubactions&logoColor=white)](https://github.com/lyn-euler/antigravity-secret-redact/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/codecov/c/github/lyn-euler/antigravity-secret-redact?style=flat-square&logo=codecov&logoColor=white)](https://codecov.io/gh/lyn-euler/antigravity-secret-redact)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-16A34A?style=flat-square)](#requirements)
[![License: MIT](https://img.shields.io/github/license/lyn-euler/antigravity-secret-redact?style=flat-square&color=blue)](LICENSE)

**English** · [简体中文](README.zh-CN.md)

</div>

---

A zero-dependency **Google Antigravity Plugin** that keeps API keys, private keys, JWTs, database passwords, and `.env` credentials **on your machine** — masking them on file reads and transparently restoring real values on writes, edits, and commands.

## Features

| Capability | Hook / Component | What It Does |
| :--- | :--- | :--- |
| **Read Redaction** | `PostToolUse` (`read_file`) | Detects secrets and replaces them with deterministic placeholders `{{REDACTED:<KIND>:<8-hex>}}` before content reaches the model. Preserves exact line numbers even for multi-line PEM keys. |
| **Local Restoration** | `PreToolUse` (`write_file`, `edit_file`, `run_command`) | Transparently restores real values locally before writing to disk or running a command. Unknown or mangled placeholders are refused (`deny`) to prevent corrupting files. |
| **Shell Secret Masking** | `PreToolUse` (`run_command`) | Automatically pipes sensitive commands (`cat .env`, `printenv`, `env`, `export -p`, etc.) through `redact_cli.py mask` — preserving keys while redacting secret values. Compatible with `rtk`. |
| **Prompt Guard** | `PreInvocation` | Blocks chat messages if you accidentally paste a raw secret into the prompt box before it is sent to the model. |
| **Audit Dashboard** | MCP App (`EN` / `中文`) | Native Antigravity panel (right aux pane `+` menu & left sidebar) for live redaction/restoration/block logs, safe Vault metadata, and rule/word/allowlist settings. |
| **Optional Local Model** | ONNX NER / Ollama | Layer a local small model for semantic PII detection (names, addresses, IDs, bank cards) with automatic fallback to deterministic rules on timeout. |

## How It Works

```mermaid
flowchart LR
    A["Local File (.env / PEM)"] -->|"read_file"| B["PostToolUse Hook"]
    B -->|"Mask + Store (0600)"| V[("Local Vault")]
    B -->|"Placeholders Only"| M["Antigravity Model"]
    M -->|"write / edit / run_command"| P["PreToolUse Hook"]
    V -.->|"Restore Real Values"| P
    P -->|"Real Values on Disk"| D["Local Disk / Masked Shell"]
```

## Requirements

- **OS**: macOS / Linux (uses Python stdlib `fcntl` file locking)
- **Antigravity**: App `v2.39.0+` / CLI `1.5.20+` (with `PostToolUse.overwriteResult` support)
- **Python**: `3.9+` (standard library only, zero third-party dependencies, no build step)

## Quick Start

### Option 1: Install via Antigravity CLI (Recommended)

```bash
agy plugin install https://github.com/lyn-euler/antigravity-secret-redact.git
```

### Option 2: Local Directory / Symlink (for Development)

```bash
# Copy
cp -R antigravity-secret-redact ~/.gemini/config/plugins/secret-redact

# Or symlink (easy git pull updates)
ln -s /path/to/antigravity-secret-redact ~/.gemini/config/plugins/secret-redact
```

Once installed, **Secret Redact** appears under **Customizations → Plugins** in Antigravity and can be toggled on/off live without restarting.

<details>
<summary><strong>Built-in Detection Rules (18+ secret &amp; PII types)</strong></summary>

| Category | Rule Kinds | Notes |
| :--- | :--- | :--- |
| **Private Keys** | `PRIVATE_KEY` | Multi-line PEM blocks, including slices split across `StartLine`/`EndLine` boundaries |
| **AI &amp; Cloud Keys** | `ANTHROPIC_KEY`, `OPENAI_KEY`, `GOOGLE_API_KEY`, `AWS_ACCESS_KEY`, `HF_TOKEN`, `XAI_KEY`, `GROQ_KEY` | High-precision provider prefixes |
| **Dev &amp; SaaS Tokens** | `GITHUB_TOKEN`, `GITLAB_TOKEN`, `SLACK_TOKEN`, `STRIPE_KEY`, `NPM_TOKEN`, `PYPI_TOKEN`, `SENDGRID_KEY`, `JWT_TOKEN` | Standard token formats |
| **Webhooks &amp; Auth** | `WEBHOOK_URL`, `URL_PASSWORD`, `AUTH_TOKEN` | Slack / Discord / Feishu / DingTalk webhooks, DB/HTTP URL passwords, Bearer/Basic headers |
| **Config Assignments** | `ENV_SECRET`, `VAULT_ENTRY` | Sensitive `KEY=value` assignments (`API_KEY`, `SECRET`, `PASSWORD`, `DSN`, `SALT`, `PAT`, etc.); ignores code expressions in source files |
| **Optional PII &amp; Custom** | `EMAIL`, `PHONE_CN`, `CUSTOM_WORD`, `custom_patterns`, `ML_*` | Configurable via CLI or Dashboard |

</details>

## Configuration & CLI

Persistent data is stored in `$PLUGIN_DATA` (falling back to `~/.gemini/antigravity/plugin_data/secret-redact` when running the CLI standalone), with `vault.json` locked to mode `0600`.

```bash
CLI=~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py

# Show active configuration and storage paths
python3 "$CLI" config show

# Initialize default config.json (see config.example.json for all options)
python3 "$CLI" config init

# Enable email / Chinese mobile phone PII redaction
python3 "$CLI" config set redact_email true
python3 "$CLI" config set redact_phone_cn true

# Add a custom sensitive word (internal domain, codename, static password)
python3 "$CLI" config add-word "internal.company.local"

# Add an allowlist entry (skip test/fixture false positives)
python3 "$CLI" config allow "sk-test-fixture-"

# Preview redaction on a local file (read-only, never modifies the file)
python3 "$CLI" test .env

# Inspect vaulted placeholder metadata (never prints raw secrets) / clear vault & rotate salt
python3 "$CLI" vault list
python3 "$CLI" vault clear
```

## Optional: Local Model Semantic Redaction (ONNX NER / Ollama)

<details>
<summary><strong>Setup instructions for ONNX NER daemon or Ollama / LM Studio / MLX</strong></summary>

### Option A: Bundled Local ONNX NER Daemon (CoreML / CPU)

```bash
# 1. Install onnxruntime + gliner into an isolated venv (never pollutes global Python)
bash ~/.gemini/config/plugins/secret-redact/scripts/setup_ner_daemon.sh

# 2. Start the local daemon (binds strictly to 127.0.0.1:18421)
~/.gemini/antigravity/plugin_data/secret-redact/ner-venv/bin/python \
  ~/.gemini/config/plugins/secret-redact/scripts/ner_daemon.py --port 18421
```
*(You can also test the daemon pipeline with zero dependencies via `--backend heuristic`.)*

### Option B: Reuse Local Ollama / LM Studio / MLX

Open **Secret Redact panel → Settings → Local Model Detection**:
1. Enable the toggle and switch mode to **Ollama / OpenAI-compatible**;
2. Set the endpoint (e.g. `http://127.0.0.1:11434/v1/chat/completions`) and model name (e.g. `qwen2.5:0.5b`);
3. Set the confidence threshold (default `0.8`), then click **Save** and **Test Connection**.

</details>

## Security Boundaries

> [!IMPORTANT]
> **Threat Model**: Secret Redact is a **guardrail against accidental leaks by a cooperative agent**, not an OS-level sandbox against an adversarial agent.

1. **Fail-Open Hook Behavior**: Per the Antigravity Hooks specification, user-level hooks that time out or crash allow the original tool call to proceed. Avoid overly broad `skip_paths` or catastrophically backtracking custom regexes.
2. **Non-Text / Dynamic Output Blind Spots**: `PostToolUse` does not receive raw tool output, so it re-reads files only for `read_file`. MCP tool outputs, browser screenshots, and binary/image/PDF reads are outside this plugin's scope.
3. **`run_command` Restoration & Shell Guard Boundaries**:
   - `block_secret_commands` (with `secret_command_mode`: `"mask"` / `"block"` / `"off"`) defaults to masking stdout/stderr of common secret-reading commands (`cat .env`, `printenv`, `env`, etc.), preserving keys while redacting secret values.
   - When placeholders are restored into `run_command`, the rewritten command line is recorded in the conversation trajectory. Output is piped through the redactor and literally scrubbed for the restored values, but if a command transforms plaintext before printing (e.g. `| rev`, `| base64`, `| xxd`, substring slicing), scrubbing cannot recognize it and plaintext may still return to model context. Only pass placeholders into trusted commands.
   - Shell access to the plugin data directory is blocked by literal matching (`vault.json`, `plugin_data/secret-redact`, and the full data directory path after stripping quotes/backslashes); `read_file` / `write_file` / `edit_file` additionally compare inodes (`os.path.samefile`) to block hardlinks. Globs, shell variables, `$(...)`, runtime decoding, or paths constructed inside scripts can still bypass the shell layer; copied vault contents passing through redaction are still masked by the `VAULT_ENTRY` rule.
4. **`wrap_commands` Option**: Defaults to `false` (for `rtk` compatibility). If you want all `run_command` outputs piped through the redactor, run `config set wrap_commands true` (note: may conflict with other `PreToolUse` command rewriters).
5. **Local Model Endpoint Isolation**: `local_model_url` defaults to loopback addresses only (`127.0.0.1` / `localhost` / `::1`) and bypasses system `HTTP_PROXY` to prevent unredacted text from leaking through proxies. To connect to a LAN endpoint, explicitly set `"local_model_allow_remote": true` in `config.json`.

## Development & Testing

```bash
# Run the full unit & end-to-end test suite (zero external dependencies)
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE) © 2026 ly0u
