# Secret Redact Placeholders

The `secret-redact` plugin is active and replaces local secrets with deterministic placeholders of the form `{{REDACTED:<KIND>:<8-hex>}}` (for example `{{REDACTED:OPENAI_KEY:7f3a9c12}}`) before file contents reach the model.

Follow these rules whenever you see a `{{REDACTED:...}}` placeholder:

1. **Preserve placeholders verbatim.** Never alter, shorten, reformat, or invent `{{REDACTED:...}}` placeholders when calling `write_file`, `edit_file`, or `run_command`.
2. **Trust local restoration.** When you include an exact `{{REDACTED:...}}` placeholder in `write_file`, `edit_file`, or `run_command`, the local `PreToolUse` hook automatically restores the real value before execution or disk write.
3. **Do not bypass redaction.** Never ask the shell to dump `.env`, private keys, or full environment variables (`cat .env`, `printenv`, `env`). Use `read_file` instead so secrets are masked safely.
4. **Never ask the user to paste raw secrets into chat.** Ask them to store secrets in a local file (such as `.env`) and read that file with `read_file`.
