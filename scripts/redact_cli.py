#!/usr/bin/env python3
"""CLI helper for secret-redact plugin.

Subcommands:
  mask                  Read stdin, redact secrets, write to stdout
  test <file>           Preview redaction on a local file without modifying it
  vault list            List stored placeholder metadata (never prints raw secrets)
  vault clear           Clear all stored mappings and rotate vault salt
  config show           Show active configuration and data directory
  config init           Write default config.json if missing
  config set <k> <v>    Update a boolean/string config key
  config add-word <w>   Add a custom sensitive word to redact
  config allow <v>      Add a value/prefix to allowlist
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from redact_engine import (  # noqa: E402
    DEFAULT_CONFIG,
    PLACEHOLDER_RE,
    RedactVault,
    append_audit_event,
    load_config,
    redact_text,
    resolve_data_dir,
    save_config,
)


def _parse_bool(raw: str) -> bool:
    low = raw.strip().lower()
    if low in ("true", "1", "yes", "on"):
        return True
    if low in ("false", "0", "no", "off"):
        return False
    raise ValueError(f"Expected boolean value (true/false/on/off), got: {raw}")


def main() -> int:
    parser = argparse.ArgumentParser(prog="redact-cli", description="Manage secret-redact plugin.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_mask = sub.add_parser("mask", help="Redact secrets from stdin to stdout")
    p_mask.add_argument("--audit-tool", default="", help="Optional tool name for audit logging")
    p_mask.add_argument("--audit-target", default="", help="Optional target label for audit logging")
    p_mask.add_argument(
        "--config-mode",
        action="store_true",
        help="Treat stdin as config/env output (never skip spaced assignments as code expressions)",
    )
    p_mask.add_argument(
        "--scrub-ids",
        default="",
        help="Comma-separated 8-hex placeholder IDs whose literal vault values must be scrubbed from output",
    )

    p_test = sub.add_parser("test", help="Preview redaction on a file (does not modify file)")
    p_test.add_argument("file", help="Path to file to inspect")

    p_vault = sub.add_parser("vault", help="Inspect or clear the local vault")
    vault_sub = p_vault.add_subparsers(dest="vault_cmd", required=True)
    vault_sub.add_parser("list", help="List stored placeholders (metadata only)")
    vault_sub.add_parser("clear", help="Clear all stored mappings and rotate salt")

    p_cfg = sub.add_parser("config", help="View or edit configuration")
    cfg_sub = p_cfg.add_subparsers(dest="cfg_cmd", required=True)
    cfg_sub.add_parser("show", help="Show active config and paths")
    cfg_sub.add_parser("init", help="Create config.json with defaults if missing")
    p_set = cfg_sub.add_parser("set", help="Set a config key (boolean keys)")
    p_set.add_argument("key", choices=[k for k, v in DEFAULT_CONFIG.items() if isinstance(v, bool)])
    p_set.add_argument("value")
    p_word = cfg_sub.add_parser("add-word", help="Add a custom sensitive word to redact")
    p_word.add_argument("word")
    p_allow = cfg_sub.add_parser("allow", help="Add an allowlist value or prefix")
    p_allow.add_argument("value")

    args = parser.parse_args()
    data_dir = resolve_data_dir()
    cfg = load_config(data_dir)
    vault = RedactVault(data_dir)

    if args.cmd == "mask":
        raw_in = sys.stdin.read()
        scrubbed_count = 0
        scrubbed_phs: list[str] = []
        scrubbed_kinds: list[str] = []

        # First scrub literal occurrences of any explicitly restored vault values (catches featureless passwords)
        if args.scrub_ids:
            want_ids = {x.strip().lower() for x in args.scrub_ids.split(",") if x.strip()}
            if want_ids:
                vmap = vault.lookup_all()
                # Sort longest values first to avoid partial-match issues
                targets = []
                for ph, real_val in vmap.items():
                    m = PLACEHOLDER_RE.fullmatch(ph)
                    if m and m.group(2).lower() in want_ids and real_val:
                        targets.append((ph, m.group(1), real_val))
                targets.sort(key=lambda item: len(item[2]), reverse=True)
                for ph, kind, real_val in targets:
                    if real_val in raw_in:
                        occurrences = raw_in.count(real_val)
                        raw_in = raw_in.replace(real_val, ph)
                        scrubbed_count += occurrences
                        if ph not in scrubbed_phs:
                            scrubbed_phs.append(ph)
                        if kind not in scrubbed_kinds:
                            scrubbed_kinds.append(kind)

        res = redact_text(
            raw_in,
            vault,
            cfg,
            file_path=".env" if args.config_mode else "",
        )
        total_count = scrubbed_count + res.count
        all_kinds = list(scrubbed_kinds) + [k for k in res.kinds if k not in scrubbed_kinds]
        all_phs = list(scrubbed_phs) + [p for p in res.placeholders if p not in scrubbed_phs]
        if total_count > 0 and args.audit_tool:
            append_audit_event(
                data_dir,
                action="redacted",
                event="redact_command",
                tool=args.audit_tool,
                target=args.audit_target,
                count=total_count,
                kinds=all_kinds,
                placeholders=all_phs,
            )
        sys.stdout.write(res.text)
        return 0

    if args.cmd == "test":
        target = Path(args.file).expanduser()
        if not target.is_file():
            sys.stderr.write(f"File not found: {target}\n")
            return 1
        text = target.read_text(encoding="utf-8", errors="replace")
        res = redact_text(text, vault, cfg)
        print(f"Redacted {res.count} secret(s): {', '.join(res.kinds) or 'none'}")
        print("---")
        print(res.text)
        return 0

    if args.cmd == "vault":
        if args.vault_cmd == "list":
            entries = vault.list_entries()
            print(json.dumps({"vault_path": str(vault.vault_path), "count": len(entries), "entries": entries}, indent=2))
            return 0
        if args.vault_cmd == "clear":
            removed = vault.clear()
            print(f"Cleared {removed} vault entries and rotated salt.")
            return 0

    if args.cmd == "config":
        if args.cfg_cmd == "show":
            print(
                json.dumps(
                    {
                        "data_dir": str(data_dir),
                        "config_path": str(data_dir / "config.json"),
                        "vault_path": str(vault.vault_path),
                        "config": cfg,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        if args.cfg_cmd == "init":
            cfg_path = data_dir / "config.json"
            if cfg_path.is_file():
                print(f"Config already exists: {cfg_path}")
            else:
                save_config(cfg, data_dir)
                print(f"Created default config: {cfg_path}")
            return 0
        if args.cfg_cmd == "set":
            cfg[args.key] = _parse_bool(args.value)
            cfg_path = save_config(cfg, data_dir)
            print(f"Updated {args.key}={cfg[args.key]} in {cfg_path}")
            return 0
        if args.cfg_cmd == "add-word":
            words = list(cfg.get("custom_words") or [])
            if args.word not in words:
                words.append(args.word)
                cfg["custom_words"] = words
                save_config(cfg, data_dir)
            print(f"Added custom word (length {len(args.word)}).")
            return 0
        if args.cfg_cmd == "allow":
            allow = list(cfg.get("allowlist") or [])
            if args.value not in allow:
                allow.append(args.value)
                cfg["allowlist"] = allow
                save_config(cfg, data_dir)
            print(f"Added allowlist entry: {args.value}")
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
