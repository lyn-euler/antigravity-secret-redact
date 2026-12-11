# Secret Redact — Antigravity Plugin

**English** | [简体中文](README.zh-CN.md)

A zero-dependency, ready-to-share **Google Antigravity Plugin** for **local bidirectional secret redaction and transparent value restoration** when using native Antigravity models:

- **Redact on file read (`PostToolUse` on `read_file`)**: Automatically detects API keys, PEM private keys, JWTs, database passwords, `.env` secrets, webhook URLs, and custom sensitive terms, replacing them with deterministic placeholders `{{REDACTED:<KIND>:<8-hex>}}` before content reaches the model.
- **Restore on write / edit / command (`PreToolUse` on `write_file` / `edit_file` / `run_command`)**: Transparently restores real values locally before writing to disk or running a command. Unknown or mangled placeholders are refused (`deny`) to prevent corrupting files.
- **Visual Audit Dashboard (MCP App)**: Built-in native panel (available from the right auxiliary pane `+` menu and the left global sidebar as **Secret Redact**) for live redaction/restoration/block logs, safe Vault metadata inspection, and visual rule/word/allowlist management.
- **User Prompt Guard (`PreInvocation`)**: Blocks chat messages if you accidentally paste a raw secret into the prompt box before it is sent to the model.
- **Sensitive Shell Command Protection**: By default, sensitive dump commands (`cat .env`, `printenv`, `env`, `export -p`, etc.) are automatically piped through `redact_cli.py mask` (preserving all keys and non-sensitive values while redacting secret values and logging audit events). Set `"secret_command_mode": "block"` in `config.json` for strict blocking. Ordinary commands pass through untouched and stay compatible with `rtk`.

---

## Requirements

- macOS / Linux (uses Python stdlib `fcntl` file locking)
- Google Antigravity (App `v2.39.0+` / CLI `1.5.20+`, with `PostToolUse.overwriteResult` support)
- Python 3.9+ (standard library only, zero third-party dependencies, no build step)

---

## Installation

### Option 1: Local Directory (Recommended for Development / Internal Sharing)

Copy or symlink the plugin directory into Antigravity's global plugins folder:

```bash
# Copy
cp -R antigravity-secret-redact ~/.gemini/config/plugins/secret-redact

# Or symlink (easy git pull updates)
ln -s /path/to/antigravity-secret-redact ~/.gemini/config/plugins/secret-redact
```

### Option 2: Share via Git Repository

Push this repository to Git so teammates can install it directly with the Antigravity CLI:

```bash
agy plugin install <your-git-repo-url>
```

Once installed, **Secret Redact** appears under **Customizations → Plugins** in Antigravity and can be toggled on/off live without restarting.

---

## Configuration & CLI Management

Persistent plugin data is stored in `$PLUGIN_DATA` (falling back to `~/.gemini/antigravity/plugin_data/secret-redact` when running the CLI standalone), with `vault.json` locked down to mode `0600`.

```bash
CLI=~/.gemini/config/plugins/secret-redact/scripts/redact_cli.py

# Show active configuration and storage paths
python3 "$CLI" config show

# Initialize default config.json (see config.example.json for all options)
python3 "$CLI" config init

# Enable email / Chinese mobile phone PII redaction
python3 "$CLI" config set redact_email true
python3 "$CLI" config set redact_phone_cn true

# Add a custom sensitive word (e.g. internal domain, codename, static password)
python3 "$CLI" config add-word "internal.company.local"

# Add an allowlist entry (skip test/fixture false positives)
python3 "$CLI" config allow "sk-test-fixture-"

# Preview redaction on a local file (read-only, does not modify the file)
python3 "$CLI" test .env

# List vaulted placeholder metadata (never prints raw secrets) / clear vault & rotate salt
python3 "$CLI" vault list
python3 "$CLI" vault clear
```

---

## Optional: Local Model Semantic Redaction (ONNX NER / Ollama)

In addition to zero-dependency deterministic rules, you can optionally layer a **local small model** for semantic PII detection (person names, addresses, ID numbers, bank cards, etc.). Timeouts automatically fall back to deterministic rules without blocking tool execution.

### Option A: Bundled Local ONNX NER Daemon (Recommended, CoreML / CPU)

```bash
# 1. Install onnxruntime + gliner into an isolated venv (never pollutes global Python)
bash ~/.gemini/config/plugins/secret-redact/scripts/setup_ner_daemon.sh

# 2. Start the local daemon (binds strictly to 127.0.0.1:18421)
~/.gemini/antigravity/plugin_data/secret-redact/ner-venv/bin/python \
  ~/.gemini/config/plugins/secret-redact/scripts/ner_daemon.py --port 18421
```
*(You can also try the daemon pipeline with zero dependencies via `--backend heuristic`.)*

### Option B: Reuse Local Ollama / LM Studio / MLX

Open **Secret Redact panel → Settings → Local Model**:
1. Enable the toggle and switch mode to **Ollama / OpenAI-compatible endpoint**;
2. Set the endpoint (e.g. `http://127.0.0.1:11434/v1/chat/completions`) and model name (e.g. `qwen2.5:0.5b`);
3. Set the confidence threshold (default `0.8`), then click **Save** and **Test Connection**.

---

## Security Boundaries

1. **Fail-Open Hook Behavior**: Per the Antigravity Hooks specification, user-level hooks that time out or crash allow the original tool call to proceed. Avoid overly broad `skip_paths` or catastrophically backtracking custom regexes.
2. **Non-Text / Dynamic Output Blind Spots**: `PostToolUse` does not receive raw tool output, so it re-reads files only for `read_file`. MCP tool outputs, browser screenshots, and binary/image/PDF reads are outside this plugin's scope.
3. **`run_command` Restoration & Shell Guard Boundaries**:
   - `block_secret_commands` (with `secret_command_mode`: `"mask"` / `"block"` / `"off"`) is a guardrail against accidental leaks, not a hard sandbox. By default it masks stdout/stderr of common secret-reading commands (`cat .env`, `printenv`, `env`, etc.), preserving keys while redacting secret values.
   - When placeholders are restored into `run_command`, the rewritten command line is recorded in the conversation trajectory. Output is piped through the redactor and literally scrubbed for the restored values, but if a command transforms the plaintext before printing (e.g. `| rev`, `| base64`, `| xxd`, substring slicing), scrubbing cannot recognize it and plaintext may still return to model context. Only pass placeholders into trusted commands.
   - The threat model is **preventing accidental leaks by a cooperative agent**, not defending against an adversarial agent. Shell access to the plugin data directory is blocked by literal matching (`vault.json`, `plugin_data/secret-redact`, and the full data directory path after stripping quotes/backslashes); `read_file` / `write_file` / `edit_file` additionally compare inodes (`os.path.samefile`) to block hardlinks. Globs, shell variables, `$(...)`, runtime decoding, or paths constructed inside scripts can still bypass the shell layer; copied vault contents passing through redaction are still masked by the `VAULT_ENTRY` rule.
4. **`wrap_commands` Option**: Defaults to `false` (for `rtk` compatibility). If you want all `run_command` outputs piped through the redactor, run `config set wrap_commands true` (note: may conflict with other `PreToolUse` command rewriters).
5. **Local Model Endpoint Isolation**: `local_model_url` defaults to loopback addresses only (`127.0.0.1` / `localhost` / `::1`) and bypasses system `HTTP_PROXY` to prevent unredacted text from leaking through proxies. To connect to a LAN endpoint, explicitly set `"local_model_allow_remote": true` in `config.json`.
