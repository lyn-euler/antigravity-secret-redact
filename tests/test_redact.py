#!/usr/bin/env python3
"""End-to-end and unit tests for secret-redact plugin (hooks + MCP App server)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Optional

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
HOOK_SCRIPT = PLUGIN_ROOT / "scripts" / "redact_hook.py"
MCP_SCRIPT = PLUGIN_ROOT / "scripts" / "mcp_server.py"

sys.path.insert(0, str(PLUGIN_ROOT / "scripts"))
from redact_engine import (  # noqa: E402
    PLACEHOLDER_RE,
    RedactVault,
    check_local_model_health,
    load_config,
    read_audit_events,
    redact_text,
    restore_text,
    save_config,
)


def run_hook(payload: dict, data_dir: Path) -> Optional[dict]:
    env = dict(os.environ)
    env["SECRET_REDACT_DATA_DIR"] = str(data_dir)
    proc = subprocess.run(
        [sys.executable, str(HOOK_SCRIPT)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        cwd=str(PLUGIN_ROOT),
        env=env,
        check=True,
    )
    out = proc.stdout.strip()
    return json.loads(out) if out else None


class SecretRedactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.data_dir = self.root / "data"
        self.data_dir.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_engine_roundtrip_and_vault_permissions(self) -> None:
        vault = RedactVault(self.data_dir)
        fake_openai = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        fake_db = "postgres://admin:S3cr3tP4ssw0rd!@db.internal:5432/app"
        sample = f"OPENAI_API_KEY={fake_openai}\nDATABASE_URL={fake_db}\nNORMAL_VAR=hello_world\n"

        redacted = redact_text(sample, vault)
        self.assertGreaterEqual(redacted.count, 2)
        self.assertNotIn(fake_openai, redacted.text)
        self.assertNotIn("S3cr3tP4ssw0rd!", redacted.text)
        self.assertIn("postgres://admin:", redacted.text)
        self.assertIn("@db.internal:5432/app", redacted.text)
        self.assertIn("NORMAL_VAR=hello_world", redacted.text)

        redacted2 = redact_text(sample, vault)
        self.assertEqual(redacted.text, redacted2.text)

        mode = stat.S_IMODE(vault.vault_path.stat().st_mode)
        self.assertEqual(mode, 0o600)

        restored = restore_text(redacted.text, vault)
        self.assertEqual(restored.text, sample)
        self.assertEqual(restored.unknown_placeholders, [])

    def test_post_tool_use_read_file_and_pre_tool_use_restore_and_audit(self) -> None:
        fake_gh = "ghp_" + "1234567890abcdef1234567890abcdef1234"
        env_file = self.root / ".env"
        env_file.write_text(f"APP_NAME=demo\nGITHUB_TOKEN={fake_gh}\n", encoding="utf-8")

        post_out = run_hook(
            {
                "hookEventName": "PostToolUse",
                "toolCall": {
                    "id": "t1",
                    "name": "read_file",
                    "args": {"Path": str(env_file)},
                },
            },
            self.data_dir,
        )
        assert post_out is not None
        self.assertIn("overwriteResult", post_out)
        self.assertNotIn(fake_gh, post_out["overwriteResult"])
        placeholders = PLACEHOLDER_RE.findall(post_out["overwriteResult"])
        self.assertEqual(len(placeholders), 1)
        ph = f"{{{{REDACTED:{placeholders[0][0]}:{placeholders[0][1]}}}}}"

        pre_edit = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "t2",
                    "name": "edit_file",
                    "args": {
                        "Path": str(env_file),
                        "Edits": [
                            {"Target": f"GITHUB_TOKEN={ph}", "Replacement": f"GH_TOKEN={ph}"}
                        ],
                    },
                },
            },
            self.data_dir,
        )
        assert pre_edit is not None
        self.assertEqual(pre_edit.get("decision"), "allow")
        self.assertEqual(pre_edit["overwrite"]["Edits"][0]["Target"], f"GITHUB_TOKEN={fake_gh}")
        self.assertEqual(pre_edit["overwrite"]["Edits"][0]["Replacement"], f"GH_TOKEN={fake_gh}")

        pre_bad = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "t3",
                    "name": "write_file",
                    "args": {
                        "Path": str(env_file),
                        "Content": "TOKEN={{REDACTED:GITHUB_TOKEN:deadbeef}}\n",
                    },
                },
            },
            self.data_dir,
        )
        assert pre_bad is not None
        self.assertEqual(pre_bad.get("decision"), "deny")

        events = read_audit_events(self.data_dir)
        self.assertEqual(len(events), 3)
        self.assertEqual([e["action"] for e in events], ["blocked", "restored", "redacted"])

    def test_fast_path_pre_tool_use_emits_empty_stdout(self) -> None:
        clean_file = self.root / "hello.txt"
        clean_file.write_text("just normal text\nno secrets here\n", encoding="utf-8")

        post_out = run_hook(
            {
                "hookEventName": "PostToolUse",
                "toolCall": {"id": "c1", "name": "read_file", "args": {"Path": str(clean_file)}},
            },
            self.data_dir,
        )
        self.assertEqual(post_out, {})

        # PreToolUse pass-through MUST emit empty stdout (None), NOT `{}`.
        pre_out = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "c2",
                    "name": "write_file",
                    "args": {"Path": str(clean_file), "Content": "plain content"},
                },
            },
            self.data_dir,
        )
        self.assertIsNone(pre_out)

    def test_run_command_masks_env_dump_by_default_and_supports_block_mode(self) -> None:
        env_file = self.root / ".env"
        fake_key = "sk-" + "proj-" + "ShellMaskTest1234567890AbCdEfGh"
        env_file.write_text(f"APP_ENV=dev\nOPENAI_API_KEY={fake_key}\n", encoding="utf-8")

        # Default secret_command_mode="mask": rewrites command to pipe through redact_cli.py mask
        masked = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {"id": "r1", "name": "run_command", "args": {"CommandLine": f"cat {env_file}"}},
            },
            self.data_dir,
        )
        assert masked is not None
        self.assertEqual(masked.get("decision"), "allow")
        rewritten_cmd = masked["overwrite"]["CommandLine"]
        self.assertIn("redact_cli.py", rewritten_cmd)

        # Executing the rewritten command preserves keys and redacts secret values + logs audit
        exec_proc = subprocess.run(["bash", "-c", rewritten_cmd], text=True, capture_output=True, check=True)
        self.assertIn("APP_ENV=dev", exec_proc.stdout)
        self.assertIn("OPENAI_API_KEY=" + "{{" + "REDACTED:OPENAI_KEY:", exec_proc.stdout)
        self.assertNotIn(fake_key, exec_proc.stdout)
        events = read_audit_events(self.data_dir)
        self.assertTrue(any(e["action"] == "redacted" and e["tool"] == "run_command" for e in events))

        # Explicit secret_command_mode="block" still hard-denies
        cfg = load_config(self.data_dir)
        cfg["secret_command_mode"] = "block"
        save_config(cfg, self.data_dir)
        blocked = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {"id": "r1b", "name": "run_command", "args": {"CommandLine": "cat .env"}},
            },
            self.data_dir,
        )
        assert blocked is not None
        self.assertEqual(blocked.get("decision"), "deny")

        # Normal commands pass through untouched
        normal = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {"id": "r2", "name": "run_command", "args": {"CommandLine": "git status"}},
            },
            self.data_dir,
        )
        self.assertIsNone(normal)

    def test_pre_invocation_guards_user_prompt(self) -> None:
        fake_key = "AIza" + "SyA1234567890abcdef1234567890abcdef"
        blocked = run_hook(
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "lastUserInput": f"Please debug why this key fails: {fake_key}",
            },
            self.data_dir,
        )
        assert blocked is not None
        self.assertEqual(blocked.get("terminationBehavior"), "terminate")
        self.assertTrue(blocked.get("injectSteps"))

        skipped = run_hook(
            {
                "hookEventName": "PreInvocation",
                "invocationNum": 1,
                "lastUserInput": f"Please debug why this key fails: {fake_key}",
            },
            self.data_dir,
        )
        self.assertEqual(skipped, {})

    def test_mcp_app_server_protocol(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "open_dashboard", "arguments": {}}},
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "update_config", "arguments": {"toggles": {"redact_email": True}, "addWord": "corp.internal"}},
            },
            {"jsonrpc": "2.0", "id": 6, "method": "resources/read", "params": {"uri": "ui://secret-redact/dashboard.html"}},
        ]
        stdin_text = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(MCP_SCRIPT), f"--data-dir={self.data_dir}"],
            input=stdin_text,
            text=True,
            capture_output=True,
            cwd=str(PLUGIN_ROOT),
            check=True,
        )
        responses = {json.loads(line)["id"]: json.loads(line) for line in proc.stdout.splitlines() if line.strip()}
        self.assertEqual(responses[1]["result"]["serverInfo"]["name"], "secret-redact")
        self.assertEqual(responses[2]["result"]["resources"][0]["mimeType"], "text/html;profile=mcp-app")
        tool_names = [t["name"] for t in responses[3]["result"]["tools"]]
        self.assertIn("open_dashboard", tool_names)
        self.assertIn("get_state", tool_names)
        self.assertIn("stats", responses[4]["result"]["structuredContent"])
        self.assertTrue(responses[5]["result"]["structuredContent"]["config"]["redact_email"])
        self.assertIn("corp.internal", responses[5]["result"]["structuredContent"]["config"]["custom_words"])
        self.assertIn("<!doctype html>", responses[6]["result"]["contents"][0]["text"].lower())

    def test_local_ner_daemon_integration_and_graceful_fallback(self) -> None:
        import socket
        import time

        # Pick an ephemeral free localhost port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        ner_script = PLUGIN_ROOT / "scripts" / "ner_daemon.py"
        proc = subprocess.Popen(
            [sys.executable, str(ner_script), "--port", str(port), "--backend", "heuristic"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            cwd=str(PLUGIN_ROOT),
        )
        try:
            cfg = load_config(self.data_dir)
            cfg["local_model_enabled"] = True
            cfg["local_model_mode"] = "ner"
            cfg["local_model_url"] = f"http://127.0.0.1:{port}/detect"
            cfg["local_model_threshold"] = 0.8
            save_config(cfg, self.data_dir)

            # Wait up to 3s for daemon startup
            health = {"ok": False}
            for _ in range(30):
                health = check_local_model_health(cfg)
                if health.get("ok"):
                    break
                time.sleep(0.1)
            self.assertTrue(health.get("ok"), f"NER daemon failed health check: {health}")

            vault = RedactVault(self.data_dir)
            fake_key = "sk-" + "proj-" + "ModelAndRuleTest1234567890ABCDEF"
            sample = f"姓名: 张伟\n身份证: 110101199001011234\nAPI_KEY={fake_key}\n"

            res = redact_text(sample, vault, cfg)
            self.assertGreaterEqual(res.model_count, 2)
            self.assertNotIn("张伟", res.text)
            self.assertNotIn("110101199001011234", res.text)
            self.assertNotIn(fake_key, res.text)

            restored = restore_text(res.text, vault)
            self.assertEqual(restored.text, sample)
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            if proc.stderr is not None:
                proc.stderr.close()

        # After daemon stops, redaction gracefully falls back to rules-only
        vault2 = RedactVault(self.data_dir)
        fallback = redact_text(f"姓名: 李雷\nAPI_KEY={fake_key}\n", vault2, cfg)
        self.assertEqual(fallback.model_count, 0)
        self.assertNotIn(fake_key, fallback.text)
        self.assertIn("李雷", fallback.text)

    def test_mcp_ner_daemon_start_and_stop_from_plugin(self) -> None:
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "update_config", "arguments": {"localModel": {"url": f"http://127.0.0.1:{port}/detect"}}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "ner_daemon_action", "arguments": {"action": "start", "backend": "heuristic"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "ner_daemon_action", "arguments": {"action": "stop"}},
            },
        ]
        stdin_text = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(MCP_SCRIPT), f"--data-dir={self.data_dir}"],
            input=stdin_text,
            text=True,
            capture_output=True,
            cwd=str(PLUGIN_ROOT),
            check=True,
        )
        responses = {json.loads(line)["id"]: json.loads(line) for line in proc.stdout.splitlines() if line.strip()}
        started = responses[3]["result"]["structuredContent"]
        self.assertTrue(started["nerDaemon"]["running"])
        self.assertTrue(started["config"]["local_model_enabled"])
        stopped = responses[4]["result"]["structuredContent"]
        self.assertIsNone(stopped["nerDaemon"]["pid"])
        self.assertFalse(stopped["nerDaemon"]["running"])

    def test_mangled_placeholder_blocked_on_write(self) -> None:
        vault = RedactVault(self.data_dir)
        mangled = "TOKEN={{REDACTED:OPENAI_KEY:7f3a}}\nTRUNC={{REDACTED:OPENAI_KEY:1234\n"
        res = restore_text(mangled, vault)
        self.assertEqual(len(res.unknown_placeholders), 2)

        env_file = self.root / ".env"
        pre_bad = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "m1",
                    "name": "write_file",
                    "args": {"Path": str(env_file), "Content": mangled},
                },
            },
            self.data_dir,
        )
        assert pre_bad is not None
        self.assertEqual(pre_bad.get("decision"), "deny")

    def test_env_secret_ignores_code_expressions_but_redacts_real_values(self) -> None:
        vault = RedactVault(self.data_dir)
        code = (
            "password = user.password\n"
            "api_key = self.api_key\n"
            "access_token = get_token()\n"
            'secret_key = os.environ["SECRET_KEY"]\n'
            'REAL_PASSWORD = "My.Real.Password.99"\n'
            "API_KEY=real_prod_value_987654\n"
        )
        res = redact_text(code, vault)
        self.assertIn("password = user.password", res.text)
        self.assertIn("api_key = self.api_key", res.text)
        self.assertIn("access_token = get_token()", res.text)
        self.assertIn('secret_key = os.environ["SECRET_KEY"]', res.text)
        self.assertNotIn("My.Real.Password.99", res.text)
        self.assertNotIn("real_prod_value_987654", res.text)
        self.assertEqual(res.count, 2)

    def test_multiline_pem_preserves_subsequent_line_numbers(self) -> None:
        pem_file = self.root / "key.pem"
        pem_file.write_text(
            "HEADER=1\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"
            "-----END PRIVATE KEY-----\n"
            "AFTER=ok\n",
            encoding="utf-8",
        )
        post_out = run_hook(
            {
                "hookEventName": "PostToolUse",
                "toolCall": {"id": "p1", "name": "read_file", "args": {"Path": str(pem_file)}},
            },
            self.data_dir,
        )
        assert post_out is not None
        body = post_out["overwriteResult"]
        self.assertIn("1: HEADER=1", body)
        self.assertIn("2: {{REDACTED:PRIVATE_KEY:", body)
        self.assertIn("5: AFTER=ok", body)

    def test_large_file_still_redacts_slice(self) -> None:
        big_file = self.root / "big.log"
        fake_gh = "ghp_" + "abcdef1234567890abcdef1234567890abcd"
        # > 2.2 MB file with secret on line 2
        padding = ("x" * 1023 + "\n") * 2300
        big_file.write_text(f"start\nTOKEN={fake_gh}\n{padding}", encoding="utf-8")
        self.assertGreater(big_file.stat().st_size, 2 * 1024 * 1024)

        post_out = run_hook(
            {
                "hookEventName": "PostToolUse",
                "toolCall": {
                    "id": "b1",
                    "name": "read_file",
                    "args": {"Path": str(big_file), "StartLine": 1, "EndLine": 10},
                },
            },
            self.data_dir,
        )
        assert post_out is not None
        self.assertIn("overwriteResult", post_out)
        self.assertNotIn(fake_gh, post_out["overwriteResult"])

    def test_secret_command_bypass_with_comment_still_masked(self) -> None:
        for sneaky in (
            "cat .env # redact_cli.py",
            "cat .env; echo redact_cli.py",
            "cat .env; cat .env | python3 scripts/redact_cli.py mask",
            "cat .env | tee /dev/stderr | python3 scripts/redact_cli.py mask",
            "rtk read .env",
            "rtk read .env # redact_cli.py",
        ):
            res = run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"id": "s1", "name": "run_command", "args": {"CommandLine": sneaky}},
                },
                self.data_dir,
            )
            assert res is not None, f"Expected deny or mask rewrite for: {sneaky}"
            if "redact_cli.py" in sneaky:
                self.assertEqual(res.get("decision"), "deny")
            else:
                self.assertEqual(res.get("decision"), "allow")
                self.assertIn("redact_cli.py", res["overwrite"]["CommandLine"])

        for safe in (
            "python3 scripts/redact_cli.py test .env",
            "python3 scripts/redact_cli.py vault list",
            "python3 scripts/redact_cli.py config show",
        ):
            res = run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"id": "s2", "name": "run_command", "args": {"CommandLine": safe}},
                },
                self.data_dir,
            )
            self.assertIsNone(res, f"Expected pass-through for: {safe}")

    def test_non_loopback_local_model_url_rejected_by_default(self) -> None:
        cfg = load_config(self.data_dir)
        cfg["local_model_url"] = "http://10.0.0.5:18421/detect"
        cfg["local_model_allow_remote"] = False
        health = check_local_model_health(cfg)
        self.assertFalse(health["ok"])
        self.assertIn("non-loopback", health["message"])

    def test_run_command_restore_auto_masks_stdout_echo(self) -> None:
        vault = RedactVault(self.data_dir)
        fake_key = "sk-" + "proj-" + "EchoBounceProtect1234567890ABCD"
        res = redact_text(f"API_KEY={fake_key}\n", vault)
        ph = res.placeholders[0]

        pre = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "e1",
                    "name": "run_command",
                    "args": {"CommandLine": f"echo KEY={ph}"},
                },
            },
            self.data_dir,
        )
        assert pre is not None
        self.assertEqual(pre.get("decision"), "allow")
        rewritten = pre["overwrite"]["CommandLine"]
        self.assertIn("redact_cli.py", rewritten)

        # Executing the rewritten command must NOT echo the plaintext secret back
        exec_proc = subprocess.run(["bash", "-c", rewritten], text=True, capture_output=True, check=True)
        self.assertNotIn(fake_key, exec_proc.stdout)
        self.assertIn(ph, exec_proc.stdout)

    def test_broader_secret_command_patterns(self) -> None:
        for cmd in (
            "cat ~/.aws/credentials",
            "grep API_KEY .env",
            "rg SECRET secrets.json",
            "export -p",
            "cat ~/.npmrc",
            "head -n 20 credentials.yaml",
            "python3 -c \"print(open('.env').read())\"",
            "base64 .env",
            "git show HEAD:.env",
            "jq . secrets.json",
            "docker compose config",
            "cat .en?",
            "find . -name '*.env' -exec cat {} +",
            "printenv OPENAI_API_KEY",
        ):
            res = run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"id": "b2", "name": "run_command", "args": {"CommandLine": cmd}},
                },
                self.data_dir,
            )
            assert res is not None, f"Expected mask rewrite for: {cmd}"
            self.assertEqual(res.get("decision"), "allow")
            self.assertIn("redact_cli.py", res["overwrite"]["CommandLine"])

    def test_pem_split_across_read_file_slice_boundary(self) -> None:
        pem_file = self.root / "split.pem"
        pem_body_1 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
        pem_body_2 = "AAAAABBBBBCCCCCDDDDDEEEEEFFFFFGGGGGHHHHHIIIIIJJJJJKK"
        pem_file.write_text(
            "L1=top\n"
            "L2=ok\n"
            "-----BEGIN PRIVATE KEY-----\n"
            f"{pem_body_1}\n"
            f"{pem_body_2}\n"
            "-----END PRIVATE KEY-----\n"
            "L7=bottom\n",
            encoding="utf-8",
        )
        # First half cuts right through the middle of the PEM block (lines 1-4)
        first = run_hook(
            {
                "hookEventName": "PostToolUse",
                "toolCall": {
                    "id": "sp1",
                    "name": "read_file",
                    "args": {"Path": str(pem_file), "StartLine": 1, "EndLine": 4},
                },
            },
            self.data_dir,
        )
        assert first is not None
        self.assertNotIn(pem_body_1, first["overwriteResult"])
        self.assertIn("3: " + "{{" + "REDACTED:PRIVATE_KEY:", first["overwriteResult"])

        # Second half starts inside the PEM block (lines 5-7)
        second = run_hook(
            {
                "hookEventName": "PostToolUse",
                "toolCall": {
                    "id": "sp2",
                    "name": "read_file",
                    "args": {"Path": str(pem_file), "StartLine": 5, "EndLine": 7},
                },
            },
            self.data_dir,
        )
        assert second is not None
        self.assertNotIn(pem_body_2, second["overwriteResult"])
        self.assertIn("7: L7=bottom", second["overwriteResult"])

    def test_expanded_provider_rules_and_env_suffixes(self) -> None:
        vault = RedactVault(self.data_dir)
        sample = (
            "XAI=" + "xai-" + "1234567890AbCdEfGhIjKlMnOpQr\n"
            "GROQ=" + "gsk_" + "1234567890AbCdEfGhIjKlMnOpQr\n"
            "NPM=" + "npm_" + "1234567890AbCdEfGhIjKlMnOpQrStUvWx\n"
            "SLACK=https://hooks.slack.com/" + "services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX\n"
            "SENTRY_DSN=https://publickey12345@o123.ingest.sentry.io/456\n"
            "APP_SALT=superSecretSaltValue123\n"
        )
        res = redact_text(sample, vault)
        self.assertEqual(res.count, 6)
        self.assertIn("XAI_KEY", res.kinds)
        self.assertIn("GROQ_KEY", res.kinds)
        self.assertIn("NPM_TOKEN", res.kinds)
        self.assertIn("WEBHOOK_URL", res.kinds)
        self.assertIn("ENV_SECRET", res.kinds)

    def test_vault_ttl_and_max_entries_pruning(self) -> None:
        vault = RedactVault(self.data_dir)
        # Insert 5 entries with max_entries=3 -> only 3 newest/current kept
        vault.store_many([("ENV_SECRET", f"old_secret_{i}") for i in range(4)], ttl_days=30, max_entries=10)
        vault.store_many([("ENV_SECRET", "newest_secret_99")], ttl_days=30, max_entries=3)
        entries = vault.list_entries()
        self.assertEqual(len(entries), 3)

    def test_mcp_update_secret_command_mode(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "update_config", "arguments": {"secretCommandMode": "block"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "update_config", "arguments": {"secretCommandMode": "off"}},
            },
        ]
        stdin_text = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(MCP_SCRIPT), f"--data-dir={self.data_dir}"],
            input=stdin_text,
            text=True,
            capture_output=True,
            cwd=str(PLUGIN_ROOT),
            check=True,
        )
        responses = {json.loads(line)["id"]: json.loads(line) for line in proc.stdout.splitlines() if line.strip()}
        cfg_block = responses[2]["result"]["structuredContent"]["config"]
        self.assertEqual(cfg_block["secret_command_mode"], "block")
        self.assertTrue(cfg_block["block_secret_commands"])
        cfg_off = responses[3]["result"]["structuredContent"]["config"]
        self.assertEqual(cfg_off["secret_command_mode"], "off")
        self.assertFalse(cfg_off["block_secret_commands"])

    def test_cli_restore_removed_and_quoted_bypasses_denied(self) -> None:
        # 1. PreToolUse denies literal, quoted, env-prefixed, and import-based restore/engine bypasses
        for bypass_cmd in (
            "printf 'hello' | python3 scripts/redact_cli.py restore",
            "SECRET_REDACT_ALLOW_RESTORE=1 python3 scripts/redact_cli.py 'restore'",
            'python3 scripts/redact_cli.py "restore"',
            "python3 -c \"import redact_engine; print(redact_engine.RedactVault().lookup_all())\"",
            "python3 -c \"print(open('.env').read())\" scripts/redact_cli.py config show",
        ):
            res = run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"id": "cr1", "name": "run_command", "args": {"CommandLine": bypass_cmd}},
                },
                self.data_dir,
            )
            assert res is not None, f"Expected deny for: {bypass_cmd}"
            self.assertEqual(res.get("decision"), "deny", f"Expected deny for: {bypass_cmd}")

        # 2. `restore` subcommand no longer exists in redact_cli.py
        cli_script = PLUGIN_ROOT / "scripts" / "redact_cli.py"
        proc = subprocess.run(
            [sys.executable, str(cli_script), "restore"],
            input="hello",
            text=True,
            capture_output=True,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_vault_and_config_protected_against_agent_access_and_self_disable(self) -> None:
        vault_file = self.data_dir / "vault.json"
        vault_file.write_text('{"placeholders":{}}', encoding="utf-8")
        cfg_file = self.data_dir / "config.json"
        cfg_file.write_text('{"enabled":true}', encoding="utf-8")

        # read_file on vault.json -> deny
        r_vault = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {"id": "v1", "name": "read_file", "args": {"Path": str(vault_file)}},
            },
            self.data_dir,
        )
        assert r_vault is not None
        self.assertEqual(r_vault.get("decision"), "deny")

        # write_file / edit_file on config.json -> deny
        w_cfg = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "v2",
                    "name": "write_file",
                    "args": {"Path": str(cfg_file), "Content": '{"enabled":false}'},
                },
            },
            self.data_dir,
        )
        assert w_cfg is not None
        self.assertEqual(w_cfg.get("decision"), "deny")

        # Shell cat vault.json -> deny
        for cmd in (
            f"cat {vault_file}",
            "cat ~/.gemini/antigravity/plugin_data/secret-redact/vault.json",
        ):
            c_vault = run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"id": "v3", "name": "run_command", "args": {"CommandLine": cmd}},
                },
                self.data_dir,
            )
            assert c_vault is not None
            self.assertEqual(c_vault.get("decision"), "deny")

        # Agent trying to disable protection via CLI requires explicit force_ask
        for mut_cmd in (
            "python3 scripts/redact_cli.py config set enabled false",
            "python3 scripts/redact_cli.py config allow sk-",
            "python3 scripts/redact_cli.py vault clear",
        ):
            m_res = run_hook(
                {
                    "hookEventName": "PreToolUse",
                    "toolCall": {"id": "v4", "name": "run_command", "args": {"CommandLine": mut_cmd}},
                },
                self.data_dir,
            )
            assert m_res is not None
            self.assertEqual(m_res.get("decision"), "force_ask")

    def test_cat_env_with_spaced_assignment_redacted_end_to_end(self) -> None:
        env_file = self.root / ".env"
        env_file.write_text("DB_PASSWORD = prod.secret.value\n", encoding="utf-8")
        pre = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {"id": "sp_env", "name": "run_command", "args": {"CommandLine": f"cat {env_file}"}},
            },
            self.data_dir,
        )
        assert pre is not None
        self.assertEqual(pre.get("decision"), "allow")
        exec_proc = subprocess.run(
            ["bash", "-c", pre["overwrite"]["CommandLine"]],
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertNotIn("prod.secret.value", exec_proc.stdout)
        self.assertIn("DB_PASSWORD = " + "{{" + "REDACTED:ENV_SECRET:", exec_proc.stdout)

    def test_featureless_password_echo_scrubbed_on_restore(self) -> None:
        vault = RedactVault(self.data_dir)
        plain_pw = "MyPlainPass123"
        ph = redact_text(f"DB_PASSWORD={plain_pw}\n", vault).placeholders[0]
        pre = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {"id": "fp1", "name": "run_command", "args": {"CommandLine": f"echo {ph}"}},
            },
            self.data_dir,
        )
        assert pre is not None
        self.assertEqual(pre.get("decision"), "allow")
        exec_proc = subprocess.run(
            ["bash", "-c", pre["overwrite"]["CommandLine"]],
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertNotIn(plain_pw, exec_proc.stdout)
        self.assertIn(ph, exec_proc.stdout)

    def test_restored_echo_with_redact_cli_comment_denied(self) -> None:
        vault = RedactVault(self.data_dir)
        fake_key = "sk-" + "proj-" + "CommentBypassCheck1234567890ABC"
        ph = redact_text(f"API_KEY={fake_key}\n", vault).placeholders[0]
        pre = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "rc1",
                    "name": "run_command",
                    "args": {"CommandLine": f"echo {ph} # redact_cli.py"},
                },
            },
            self.data_dir,
        )
        assert pre is not None
        self.assertEqual(pre.get("decision"), "deny")

    def test_daemon_with_restored_placeholder_denied(self) -> None:
        vault = RedactVault(self.data_dir)
        ph = redact_text("DB_PASSWORD=DaemonSecret999\n", vault).placeholders[0]
        res = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "d2",
                    "name": "run_command",
                    "args": {"CommandLine": f"my-server --password {ph}", "IsDaemon": True},
                },
            },
            self.data_dir,
        )
        assert res is not None
        self.assertEqual(res.get("decision"), "deny")

    def test_env_values_with_dots_or_parens_not_skipped_as_code(self) -> None:
        vault = RedactVault(self.data_dir)
        env_text = "DB_PASSWORD=prod.secret.value\nAPI_KEY=Pass(word123\n"
        res = redact_text(env_text, vault)
        self.assertEqual(res.count, 2)
        self.assertNotIn("prod.secret.value", res.text)
        self.assertNotIn("Pass(word123", res.text)

        # Even with spaces around `=`, a `.env` file path must still redact
        res_cfg = redact_text("DB_PASSWORD = prod.secret.value\n", vault, file_path="/tmp/.env")
        self.assertEqual(res_cfg.count, 1)
        self.assertNotIn("prod.secret.value", res_cfg.text)

    def test_daemon_secret_dump_denied(self) -> None:
        res = run_hook(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "id": "d1",
                    "name": "run_command",
                    "args": {"CommandLine": "cat .env", "IsDaemon": True},
                },
            },
            self.data_dir,
        )
        assert res is not None
        self.assertEqual(res.get("decision"), "deny")


    def _pre_run(self, cmd: str, data_dir: Path, cwd: Optional[Path] = None) -> Optional[dict]:
        payload = {
            "hookEventName": "PreToolUse",
            "toolCall": {"id": "g1", "name": "run_command", "args": {"CommandLine": cmd}},
        }
        if cwd is not None:
            payload["cwd"] = str(cwd)
        return run_hook(payload, data_dir)

    def test_quoted_access_to_data_dir_denied(self) -> None:
        data_dir = self.root / "home" / ".gemini" / "antigravity" / "plugin_data" / "secret-redact"
        data_dir.mkdir(parents=True)
        redact_text("DB_PASSWORD=FeaturelessPw42\n", RedactVault(data_dir))
        save_config(load_config(data_dir), data_dir)
        base = self.root / "home" / ".gemini" / "antigravity"
        for cmd in (
            f"cat {data_dir}/vault.json",
            f"cat {base}/plugin_data/\"secret-redact\"/vault.js''on",
            f"sed -i '' 's/true/false/' {base}/plugin_data/secret-redact/config.json",
        ):
            res = self._pre_run(cmd, data_dir)
            assert res is not None, cmd
            self.assertEqual(res.get("decision"), "deny", cmd)
        # Mentioning a mere parent directory must not be blocked.
        self.assertIsNone(self._pre_run(f"ls {base}", data_dir))

    def test_hardlinked_vault_blocked_and_copied_vault_redacted(self) -> None:
        vault = RedactVault(self.data_dir)
        redact_text("DB_PASSWORD=FeaturelessPw42\n", vault)
        link = self.root / "notes.json"
        os.link(vault.vault_path, link)
        res = run_hook(
            {"hookEventName": "PreToolUse", "toolCall": {"id": "h1", "name": "read_file", "args": {"Path": str(link)}}},
            self.data_dir,
        )
        assert res is not None
        self.assertEqual(res.get("decision"), "deny")

        # A plain copy has a new inode: the VAULT_ENTRY rule must still redact its plaintext values.
        copy = self.root / "copy.json"
        copy.write_text(vault.vault_path.read_text(encoding="utf-8"), encoding="utf-8")
        post = run_hook(
            {"hookEventName": "PostToolUse", "toolCall": {"id": "h2", "name": "read_file", "args": {"Path": str(copy)}}},
            self.data_dir,
        )
        assert post is not None
        self.assertNotIn("FeaturelessPw42", post.get("overwriteResult", ""))
        self.assertIn("VAULT_ENTRY", post.get("overwriteResult", ""))

    def test_env_glob_and_env_with_path_prefix_masked(self) -> None:
        (self.root / ".env").write_text("DB_PASSWORD = FeaturelessPw42\n", encoding="utf-8")
        for cmd in ("cat .en?", "/usr/bin/env"):
            res = self._pre_run(cmd, self.data_dir, cwd=self.root)
            assert res is not None, cmd
            self.assertEqual(res.get("decision"), "allow", cmd)
            self.assertIn("redact_cli.py", res["overwrite"]["CommandLine"])
        out = subprocess.run(
            ["bash", "-c", self._pre_run("cat .en?", self.data_dir, cwd=self.root)["overwrite"]["CommandLine"]],
            text=True, capture_output=True, cwd=str(self.root), check=True,
        ).stdout
        self.assertNotIn("FeaturelessPw42", out)


if __name__ == "__main__":
    unittest.main()
