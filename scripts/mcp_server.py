#!/usr/bin/env python3
"""Zero-dependency stdio MCP App server for Secret Redact dashboard panel.

Exposes:
- Resource `ui://secret-redact/dashboard.html` (text/html;profile=mcp-app)
- Tool `open_dashboard` (entrypoints: aux_pane + global)
- App-only tools (visibility: ["app"], hidden from model):
  - `get_state`
  - `update_config`
  - `clear_vault`
  - `clear_audit`
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
PLUGIN_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from redact_engine import (  # noqa: E402
    DEFAULT_CONFIG,
    RedactVault,
    check_local_model_health,
    clear_audit_events,
    load_config,
    read_audit_events,
    resolve_data_dir,
    save_config,
)

APP_URI = "ui://secret-redact/dashboard.html"
MIME_MCP_APP = "text/html;profile=mcp-app"
DEFAULT_HTML_PATH = PLUGIN_ROOT / "ui" / "dashboard.html"

BOOL_CONFIG_KEYS = {k for k, v in DEFAULT_CONFIG.items() if isinstance(v, bool)}


def _parse_ner_port(cfg: Dict[str, Any]) -> int:
    url = str(cfg.get("local_model_url") or "http://127.0.0.1:18421/detect")
    m = re.search(r":(\d+)(?:/|$)", url)
    if m:
        port = int(m.group(1))
        if 1024 <= port <= 65535:
            return port
    return 18421


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _is_ner_daemon_pid(pid: int) -> bool:
    """Verify that `pid` is alive and actually corresponds to our ner_daemon.py process."""
    if not _pid_alive(pid):
        return False
    try:
        proc = subprocess.run(
            ["ps", "-p", str(pid), "-o", "command="],
            capture_output=True,
            text=True,
            timeout=1.0,
        )
        return proc.returncode == 0 and "ner_daemon.py" in (proc.stdout or "")
    except (OSError, subprocess.SubprocessError):
        return False


def _read_pid(path: Path, *, expected_cmd: str = "") -> Optional[int]:
    if not path.is_file():
        return None
    try:
        pid = int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    if not _pid_alive(pid):
        return None
    if expected_cmd:
        try:
            proc = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                capture_output=True,
                text=True,
                timeout=1.0,
            )
            if proc.returncode != 0 or expected_cmd not in (proc.stdout or ""):
                return None
        except (OSError, subprocess.SubprocessError):
            return None
    return pid


def _tail_file(path: Path, max_lines: int = 8) -> str:
    if not path.is_file():
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-max_lines:])
    except OSError:
        return ""


def _get_ner_daemon_status(data_dir: Path, cfg: Dict[str, Any]) -> Dict[str, Any]:
    venv_py = data_dir / "ner-venv" / "bin" / "python"
    pid = _read_pid(data_dir / "ner-daemon.pid", expected_cmd="ner_daemon.py")
    install_pid = _read_pid(data_dir / "ner-install.pid", expected_cmd="setup_ner_daemon.sh")
    port = _parse_ner_port(cfg)
    health = None
    if pid is not None or (cfg.get("local_model_enabled", False) and cfg.get("local_model_mode", "ner") == "ner"):
        h = check_local_model_health(cfg)
        if h.get("ok"):
            health = h
    return {
        "venvInstalled": venv_py.is_file(),
        "installing": install_pid is not None,
        "installLog": _tail_file(data_dir / "ner-install.log", 6) if (install_pid is not None or (data_dir / "ner-install.log").is_file()) else "",
        "running": pid is not None or bool(health and health.get("ok")),
        "pid": pid,
        "port": port,
        "health": health,
        "daemonLog": _tail_file(data_dir / "ner-daemon.log", 6) if pid is not None else "",
    }


def _handle_ner_action(action: str, data_dir: Path, backend: str = "auto") -> Tuple[str, Dict[str, Any]]:
    cfg = load_config(data_dir)
    port = _parse_ner_port(cfg)
    pid_file = data_dir / "ner-daemon.pid"
    install_pid_file = data_dir / "ner-install.pid"
    daemon_log = data_dir / "ner-daemon.log"
    install_log = data_dir / "ner-install.log"
    venv_py = data_dir / "ner-venv" / "bin" / "python"

    if action == "install":
        if _read_pid(install_pid_file, expected_cmd="setup_ner_daemon.sh") is not None:
            return "ONNX NER environment installation is already in progress.", _build_state(data_dir)
        setup_script = SCRIPT_DIR / "setup_ner_daemon.sh"
        env = dict(os.environ)
        env["SECRET_REDACT_DATA_DIR"] = str(data_dir)
        log_fh = open(install_log, "w", encoding="utf-8")
        proc = subprocess.Popen(
            ["bash", str(setup_script)],
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            cwd=str(PLUGIN_ROOT),
            env=env,
            start_new_session=True,
        )
        log_fh.close()
        install_pid_file.write_text(str(proc.pid), encoding="utf-8")
        return "Started background installation of isolated ONNX NER venv.", _build_state(data_dir)

    if action == "start":
        existing = _read_pid(pid_file, expected_cmd="ner_daemon.py")
        if existing is not None:
            return f"Local NER daemon is already running (PID {existing}).", _build_state(data_dir)
        py_bin = str(venv_py) if venv_py.is_file() else sys.executable
        ner_script = SCRIPT_DIR / "ner_daemon.py"
        log_fh = open(daemon_log, "w", encoding="utf-8")
        proc = subprocess.Popen(
            [py_bin, str(ner_script), "--port", str(port), "--backend", backend],
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            cwd=str(PLUGIN_ROOT),
            start_new_session=True,
        )
        log_fh.close()
        pid_file.write_text(str(proc.pid), encoding="utf-8")

        # Auto-enable local model in config when started from panel
        cfg["local_model_enabled"] = True
        cfg["local_model_mode"] = "ner"
        cfg["local_model_url"] = f"http://127.0.0.1:{port}/detect"
        save_config(cfg, data_dir)

        # Wait briefly (up to 1.2s) for fast backends so status reflects immediately
        for _ in range(6):
            if check_local_model_health(cfg).get("ok"):
                break
            time.sleep(0.2)
        return f"Started local NER daemon on port {port}.", _build_state(data_dir)

    if action == "stop":
        pid = _read_pid(pid_file, expected_cmd="ner_daemon.py")
        if pid is not None and _is_ner_daemon_pid(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            # Wait briefly for graceful exit so status reflects stopped immediately
            for _ in range(10):
                if not _pid_alive(pid):
                    break
                time.sleep(0.1)
        try:
            pid_file.unlink(missing_ok=True)
        except OSError:
            pass
        return "Stopped local NER daemon.", _build_state(data_dir)

    return f"Unknown action: {action}", _build_state(data_dir)


_AUDIT_CACHE: Dict[str, Tuple[Tuple[int, int], int, int, int, int, List[Dict[str, Any]]]] = {}


def _get_cached_audit_summary(
    data_dir: Path, event_limit: int = 300
) -> Tuple[int, int, int, int, List[Dict[str, Any]]]:
    """Return (redacted_total, restored_total, blocked_total, event_count, recent_events).

    Caches parsed audit.jsonl by (mtime_ns, size) so 3s dashboard polling does zero
    file I/O or JSON parsing when audit.jsonl has not changed.
    """
    audit_path = data_dir / "audit.jsonl"
    cache_key = f"{audit_path}:{event_limit}"
    try:
        st = audit_path.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        _AUDIT_CACHE.pop(cache_key, None)
        return 0, 0, 0, 0, []

    cached = _AUDIT_CACHE.get(cache_key)
    if cached is not None and cached[0] == sig:
        return cached[1], cached[2], cached[3], cached[4], cached[5]

    all_events = read_audit_events(data_dir, limit=10000)
    redacted_total = sum(e.get("count", 0) for e in all_events if e.get("action") == "redacted")
    restored_total = sum(e.get("count", 0) for e in all_events if e.get("action") == "restored")
    blocked_total = sum(1 for e in all_events if e.get("action") == "blocked")
    recent = all_events[:event_limit]
    _AUDIT_CACHE[cache_key] = (sig, redacted_total, restored_total, blocked_total, len(all_events), recent)
    return redacted_total, restored_total, blocked_total, len(all_events), recent


def _build_state(data_dir: Path, event_limit: int = 300) -> Dict[str, Any]:
    cfg = load_config(data_dir)
    vault = RedactVault(data_dir)
    redacted_total, restored_total, blocked_total, event_count, events = _get_cached_audit_summary(
        data_dir, event_limit=event_limit
    )
    vault_entries = vault.list_entries()

    return {
        "stats": {
            "redacted": redacted_total,
            "restored": restored_total,
            "blocked": blocked_total,
            "vaultCount": len(vault_entries),
            "eventCount": event_count,
        },
        "events": events,
        "vault": vault_entries,
        "config": cfg,
        "nerDaemon": _get_ner_daemon_status(data_dir, cfg),
        "paths": {
            "dataDir": str(data_dir),
            "configPath": str(data_dir / "config.json"),
            "vaultPath": str(vault.vault_path),
            "auditPath": str(data_dir / "audit.jsonl"),
        },
    }


def _tool_result(summary: str, state: Dict[str, Any], is_error: bool = False) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "content": [{"type": "text", "text": summary}],
        "structuredContent": state,
    }
    if is_error:
        res["isError"] = True
    return res


def _handle_tool_call(name: str, args: Dict[str, Any], data_dir: Path) -> Dict[str, Any]:
    if name == "open_dashboard":
        state = _build_state(data_dir)
        s = state["stats"]
        summary = (
            f"Secret Redact panel opened: {s['redacted']} redacted, "
            f"{s['restored']} restored, {s['blocked']} blocked, {s['vaultCount']} vaulted."
        )
        return _tool_result(summary, state)

    if name == "get_state":
        state = _build_state(data_dir)
        return _tool_result("Refreshed Secret Redact state.", state)

    if name == "update_config":
        cfg = load_config(data_dir)
        changed = False

        toggles = args.get("toggles")
        if isinstance(toggles, dict):
            for k, v in toggles.items():
                if k in BOOL_CONFIG_KEYS and isinstance(v, bool):
                    cfg[k] = v
                    changed = True

        add_word = args.get("addWord")
        if isinstance(add_word, str) and len(add_word.strip()) >= 3:
            w = add_word.strip()
            words = list(cfg.get("custom_words") or [])
            if w not in words:
                words.append(w)
                cfg["custom_words"] = words
                changed = True

        remove_word = args.get("removeWord")
        if isinstance(remove_word, str):
            words = [w for w in (cfg.get("custom_words") or []) if w != remove_word]
            cfg["custom_words"] = words
            changed = True

        add_allow = args.get("addAllow")
        if isinstance(add_allow, str) and add_allow.strip():
            a = add_allow.strip()
            allow = list(cfg.get("allowlist") or [])
            if a not in allow:
                allow.append(a)
                cfg["allowlist"] = allow
                changed = True

        remove_allow = args.get("removeAllow")
        if isinstance(remove_allow, str):
            allow = [a for a in (cfg.get("allowlist") or []) if a != remove_allow]
            cfg["allowlist"] = allow
            changed = True

        secret_cmd_mode = args.get("secretCommandMode")
        if secret_cmd_mode in ("mask", "block", "off"):
            cfg["secret_command_mode"] = secret_cmd_mode
            cfg["block_secret_commands"] = secret_cmd_mode != "off"
            changed = True

        lm = args.get("localModel")
        if isinstance(lm, dict):
            if lm.get("mode") in ("ner", "openai"):
                cfg["local_model_mode"] = lm["mode"]
                changed = True
            if isinstance(lm.get("url"), str):
                cfg["local_model_url"] = lm["url"].strip()
                changed = True
            if isinstance(lm.get("name"), str):
                cfg["local_model_name"] = lm["name"].strip()
                changed = True
            if isinstance(lm.get("threshold"), (int, float)):
                cfg["local_model_threshold"] = max(0.3, min(0.99, float(lm["threshold"])))
                changed = True
            if isinstance(lm.get("timeoutMs"), (int, float)):
                cfg["local_model_timeout_ms"] = max(200, min(5000, int(lm["timeoutMs"])))
                changed = True

        if changed:
            save_config(cfg, data_dir)

        state = _build_state(data_dir)
        return _tool_result("Updated Secret Redact configuration.", state)

    if name == "check_local_model":
        cfg = load_config(data_dir)
        health = check_local_model_health(cfg)
        state = _build_state(data_dir)
        state["localModelHealth"] = health
        return _tool_result(health.get("message", "Checked local model."), state)

    if name == "ner_daemon_action":
        action = str(args.get("action") or "")
        backend = str(args.get("backend") or "auto")
        msg, state = _handle_ner_action(action, data_dir, backend=backend)
        return _tool_result(msg, state)

    if name == "clear_vault":
        vault = RedactVault(data_dir)
        removed = vault.clear()
        state = _build_state(data_dir)
        return _tool_result(f"Cleared {removed} vault entries and rotated salt.", state)

    if name == "clear_audit":
        removed = clear_audit_events(data_dir)
        state = _build_state(data_dir)
        return _tool_result(f"Cleared {removed} audit log entries.", state)

    return _tool_result(f"Unknown tool: {name}", _build_state(data_dir), is_error=True)


TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "open_dashboard",
        "title": "Secret Redact",
        "description": "Open the Secret Redact audit log, vault status, and rule settings panel.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "_meta": {
            "ui": {"resourceUri": APP_URI},
            "com.google.antigravity/ui": {
                "entrypoints": [
                    {"type": "aux_pane", "title": "Secret Redact"},
                    {"type": "global", "title": "Secret Redact"},
                ]
            },
        },
    },
    {
        "name": "get_state",
        "title": "Refresh Secret Redact state",
        "description": "Fetch current audit events, vault metadata, and configuration.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "update_config",
        "title": "Update Secret Redact config",
        "description": "Update boolean toggles, custom words, or allowlist entries.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "toggles": {"type": "object", "additionalProperties": {"type": "boolean"}},
                "addWord": {"type": "string"},
                "removeWord": {"type": "string"},
                "addAllow": {"type": "string"},
                "removeAllow": {"type": "string"},
                "secretCommandMode": {"type": "string", "enum": ["mask", "block", "off"]},
                "localModel": {
                    "type": "object",
                    "properties": {
                        "mode": {"type": "string"},
                        "url": {"type": "string"},
                        "name": {"type": "string"},
                        "threshold": {"type": "number"},
                        "timeoutMs": {"type": "number"},
                    },
                },
            },
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "check_local_model",
        "title": "Check local model health",
        "description": "Probe the configured local ONNX NER or OpenAI-compatible model endpoint.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "ner_daemon_action",
        "title": "Manage local ONNX NER daemon",
        "description": "Install, start, or stop the bundled local ONNX NER daemon from the dashboard.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["install", "start", "stop"]},
                "backend": {"type": "string", "enum": ["auto", "gliner-onnx", "heuristic"]},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "clear_vault",
        "title": "Clear Secret Redact vault",
        "description": "Clear all stored placeholder mappings and rotate the HMAC salt.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    {
        "name": "clear_audit",
        "title": "Clear audit log",
        "description": "Clear all recorded redaction/restoration/block audit events.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "_meta": {"ui": {"visibility": ["app"]}},
    },
]


def _read_html(html_path: Path) -> str:
    if html_path.is_file():
        return html_path.read_text(encoding="utf-8")
    return "<!doctype html><html><body><p>Secret Redact dashboard HTML not found.</p></body></html>"


def _send(obj: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _handle_request(req: Dict[str, Any], data_dir: Path, html_path: Path) -> Optional[Dict[str, Any]]:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    # Notifications have no id and expect no response.
    if req_id is None:
        return None

    if method == "initialize":
        client_ver = params.get("protocolVersion") or "2025-06-18"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": client_ver,
                "capabilities": {
                    "tools": {},
                    "resources": {},
                },
                "serverInfo": {
                    "name": "secret-redact",
                    "version": "0.4.0",
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "resources/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resources": [
                    {
                        "uri": APP_URI,
                        "name": "Secret Redact Dashboard",
                        "description": "Audit log, vault metadata, and rule settings for Secret Redact.",
                        "mimeType": MIME_MCP_APP,
                        "_meta": {"ui": {"prefersBorder": False}},
                    }
                ]
            },
        }

    if method == "resources/read":
        uri = params.get("uri")
        if uri != APP_URI:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "contents": [
                    {
                        "uri": APP_URI,
                        "mimeType": MIME_MCP_APP,
                        "text": _read_html(html_path),
                        "_meta": {"ui": {"prefersBorder": False}},
                    }
                ]
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SCHEMA}}

    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            tool_args = {}
        result = _handle_tool_call(tool_name, tool_args, data_dir)
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Secret Redact MCP App server")
    parser.add_argument("--data-dir", default="", help="Persistent plugin data directory")
    parser.add_argument("--html", default="", help="Override path to dashboard.html")
    args = parser.parse_args()

    if args.data_dir:
        os.environ["SECRET_REDACT_DATA_DIR"] = args.data_dir
    data_dir = resolve_data_dir()
    html_override = args.html or os.environ.get("SECRET_REDACT_APP_HTML", "")
    html_path = Path(html_override).expanduser() if html_override else DEFAULT_HTML_PATH

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        try:
            resp = _handle_request(req, data_dir, html_path)
            if resp is not None:
                _send(resp)
        except Exception as exc:
            if req.get("id") is not None:
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "error": {"code": -32603, "message": str(exc)},
                    }
                )


if __name__ == "__main__":
    main()
