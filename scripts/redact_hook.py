#!/usr/bin/env python3
"""Antigravity lifecycle hook entrypoint for secret-redact plugin.

Handles:
- PostToolUse (read_file): redacts secrets in the read slice via overwriteResult
- PreToolUse (write_file, edit_file, run_command): restores placeholders locally via overwrite,
  blocks unknown placeholders, and optionally blocks raw secret-dumping shell commands.
  IMPORTANT: On pass-through, PreToolUse emits empty stdout (not `{}`), because Antigravity
  treats a JSON object without `decision` as a denial.
- PreInvocation: blocks user prompts containing raw secrets before they reach the model.
"""

from __future__ import annotations

import glob as _glob
import json
import os
import re
import shlex
import sys
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from redact_engine import (  # noqa: E402
    PLACEHOLDER_PREFIX,
    PLACEHOLDER_RE,
    RedactVault,
    append_audit_event,
    detect_secrets,
    load_config,
    redact_text,
    resolve_data_dir,
    restore_text,
)

BINARY_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".pdf",
    ".mp3",
    ".mp4",
    ".wav",
    ".mov",
    ".avi",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".wasm",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".pb",
    ".pyc",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
}

MAX_SLICE_BYTES = 2 * 1024 * 1024  # 2 MB cap on extracted slice
MAX_READ_LINES = 800
MAX_PEM_EXTEND_LINES = 100

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")

_SENSITIVE_FILE_RE = (
    r"(?:(?:^|[\s/\"':=*])\.en(?:v(?:\.[A-Za-z0-9._-]+)?|[?*])"
    r"|\bid_(?:rsa|ed25519|ecdsa)\b"
    r"|\.(?:pem|key|p12)\b"
    r"|(?:^|[\s/\"':=*])\.(?:npmrc|netrc|pypirc|htpasswd)\b"
    r"|\.aws/credentials\b"
    r"|\.kube/config\b"
    r"|\b(?:secrets|credentials)\.(?:json|ya?ml|toml|env|ini)\b)"
)

SECRET_CMD_PATTERNS = [
    re.compile(r"(?:^|[;&|(]\s*)(?:rtk\s+|command\s+|exec\s+)?(?:\S*/)?(?:printenv|env|export\s+-p)\b"),
    re.compile(r"\bdocker(?:\s+compose|-compose)\s+config\b"),
    re.compile(_SENSITIVE_FILE_RE),
]

_PROTECTED_DATA_CMD_RE = re.compile(
    r"(?:\bvault\.json\b|plugin_data/secret-redact|\bredact_engine\b)"
)


def _is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTS:
        return True
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(4096)
        return b"\x00" in chunk
    except OSError:
        return True


def _handle_post_tool_use(payload: Dict[str, Any], vault: RedactVault, cfg: Dict[str, Any]) -> Dict[str, Any]:
    if payload.get("error"):
        return {}

    tool_call = payload.get("toolCall") or {}
    if tool_call.get("name") != "read_file":
        return {}

    args = tool_call.get("args") or {}
    raw_path = args.get("Path") or args.get("path")
    if not raw_path or not isinstance(raw_path, str):
        return {}

    path = Path(raw_path).expanduser()
    if not path.is_absolute():
        cwd = payload.get("cwd")
        if cwd:
            path = Path(cwd) / path

    path_str = str(path)
    for skip in cfg.get("skip_paths", []) or []:
        if skip and skip in path_str:
            return {}

    if not path.is_file():
        return {}
    if _is_binary_file(path):
        return {}

    start_line = args.get("StartLine")
    end_line = args.get("EndLine")
    start_idx = max(1, int(start_line)) if isinstance(start_line, int) and start_line > 0 else 1
    if isinstance(end_line, int) and end_line >= start_idx:
        requested_end = min(end_line, start_idx + MAX_READ_LINES - 1)
    else:
        requested_end = start_idx + MAX_READ_LINES - 1

    # Stream lines so even large files (>2 MB) have their read slice redacted instead of failing open.
    # Also keep a small rolling pre-window and optional post-window so multi-line PEM private keys
    # split across a StartLine/EndLine boundary are still detected and redacted completely.
    pre_window: Deque[Tuple[int, str]] = deque(maxlen=MAX_PEM_EXTEND_LINES)
    selected_lines: List[str] = []
    post_lines: List[str] = []
    slice_bytes = 0
    total_lines = 0
    slice_done = False
    need_post_pem = False

    def _has_unclosed_pem(lines_buf: List[str]) -> bool:
        joined = "".join(lines_buf)
        begins = list(_PEM_BEGIN_RE.finditer(joined))
        ends = list(_PEM_END_RE.finditer(joined))
        return bool(begins and (not ends or begins[-1].start() > ends[-1].start()))

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line_no, line in enumerate(fh, 1):
                total_lines = line_no
                if line_no < start_idx:
                    pre_window.append((line_no, line))
                elif not slice_done and line_no <= requested_end:
                    encoded_len = len(line.encode("utf-8", errors="replace"))
                    if slice_bytes + encoded_len > MAX_SLICE_BYTES and selected_lines:
                        slice_done = True
                        need_post_pem = _has_unclosed_pem(selected_lines)
                        if need_post_pem and len(post_lines) < MAX_PEM_EXTEND_LINES:
                            post_lines.append(line)
                            if _PEM_END_RE.search(line):
                                need_post_pem = False
                        continue
                    selected_lines.append(line)
                    slice_bytes += encoded_len
                    if line_no == requested_end:
                        slice_done = True
                        need_post_pem = _has_unclosed_pem(selected_lines)
                elif need_post_pem and len(post_lines) < MAX_PEM_EXTEND_LINES:
                    post_lines.append(line)
                    if _PEM_END_RE.search(line):
                        need_post_pem = False
    except OSError:
        return {}

    if total_lines == 0 or not selected_lines:
        return {}

    end_idx = start_idx + len(selected_lines) - 1

    # Check if an orphan PEM END marker appears in selected_lines before any BEGIN marker;
    # if so, prepend lines back to the matching BEGIN marker from pre_window.
    prefix_lines: List[str] = []
    eff_start_idx = start_idx
    joined_sel = "".join(selected_lines)
    first_end = _PEM_END_RE.search(joined_sel)
    first_begin = _PEM_BEGIN_RE.search(joined_sel)
    if first_end and (first_begin is None or first_end.start() < first_begin.start()):
        pre_list = list(pre_window)
        for idx in range(len(pre_list) - 1, -1, -1):
            ln_no, ln_text = pre_list[idx]
            if _PEM_BEGIN_RE.search(ln_text):
                prefix_lines = [t for _, t in pre_list[idx:]]
                eff_start_idx = ln_no
                break

    slice_text = "".join(prefix_lines) + joined_sel + "".join(post_lines)

    byte_offset = args.get("ByteOffset")
    if isinstance(byte_offset, int) and byte_offset > 0:
        prefix_bytes = len("".join(prefix_lines).encode("utf-8", errors="replace"))
        raw_bytes = slice_text.encode("utf-8", errors="replace")
        actual_offset = prefix_bytes + byte_offset
        if actual_offset < len(raw_bytes):
            eff_start_idx += raw_bytes[:actual_offset].count(b"\n")
            slice_text = raw_bytes[actual_offset:].decode("utf-8", errors="replace")

    res = redact_text(slice_text, vault, cfg, file_path=path_str)
    if res.count == 0:
        return {}

    append_audit_event(
        vault.data_dir,
        action="redacted",
        event="redact_read",
        tool="read_file",
        target=f"{path_str} (L{start_idx}-{end_idx})",
        count=res.count,
        kinds=res.kinds,
        placeholders=res.placeholders,
    )

    # Preserve exact original line numbers even when multi-line secrets (e.g. PEM private keys)
    # collapse into a single-line placeholder, and clip output back to the requested [start_idx, end_idx].
    vault_map = vault.lookup_all()
    numbered: List[str] = []
    cur_line = eff_start_idx
    for line in res.text.splitlines():
        extra_newlines = 0
        if PLACEHOLDER_PREFIX in line:
            for m in PLACEHOLDER_RE.finditer(line):
                orig_val = vault_map.get(m.group(0), "")
                if "\n" in orig_val:
                    extra_newlines += orig_val.count("\n")
        span_end = cur_line + extra_newlines
        if span_end >= start_idx and cur_line <= end_idx:
            numbered.append(f"{cur_line}: {line}")
        cur_line = span_end + 1

    kinds_str = ", ".join(res.kinds)
    header = (
        f"[secret-redact] Redacted {res.count} secret(s) ({kinds_str}) "
        f"in {path.name} (lines {start_idx}-{end_idx} of {total_lines}). "
        f"Keep {{{{REDACTED:...}}}} placeholders verbatim when editing; "
        f"they will be restored locally on write.\n"
    )
    return {"overwriteResult": header + "\n".join(numbered)}


def _deny(reason: str) -> Dict[str, Any]:
    return {"decision": "deny", "reason": reason}


def _resolve_tool_path(raw_path: Any, cwd: Optional[str]) -> Optional[Path]:
    if not raw_path or not isinstance(raw_path, str):
        return None
    p = Path(raw_path).expanduser()
    if not p.is_absolute() and cwd:
        p = Path(cwd) / p
    try:
        return p.resolve()
    except OSError:
        return p


def _same_file(a: Path, b: Path) -> bool:
    try:
        return a.exists() and b.exists() and os.path.samefile(a, b)
    except OSError:
        return False


_GLOB_CHARS_RE = re.compile(r"[*?\[]")
_PATH_TOKEN_RE = re.compile(r"[^\s;&|<>()`]+")
MAX_GLOB_MATCHES = 256
MAX_PATH_BASES = 8  # cwd + up to 7 directories named in the command (bounds token x base expansion)
_DOTGLOB_RE = re.compile(r"\bdotglob\b|\bGLOB_DOTS\b|\bglob_dots\b", re.IGNORECASE)
_URL_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


_VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


def _expand_vars(text: str, env: Dict[str, str]) -> str:
    return _VAR_RE.sub(lambda m: env.get(m.group(1) or m.group(2), m.group(0)), text)


def _expand_command_paths(cmd: str, cwd: Optional[str]) -> List[Path]:
    """Best-effort list of filesystem paths a shell command may touch.

    Strips quotes/backslashes, expands `~` and `$VARS` (hook env plus in-command assignments), expands globs,
    and resolves relative paths against the cwd plus any directory mentioned earlier (e.g. after `cd`).
    Globs follow default bash/zsh semantics: `*` does not match dotfiles unless the command enables
    `dotglob` / `GLOB_DOTS` (a `.`-prefixed pattern like `.e*` still matches `.env`).
    This is defense in depth: command substitution or runtime-decoded paths can still evade it.
    """
    normalized = re.sub(r"[\"'\\]", "", cmd)
    # Honor simple in-command assignments (`HOME=/x; cat $HOME/...`, `export D=...`).
    env = dict(os.environ)
    for name, val in re.findall(r"(?:^|[\s;&|(])(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=([^\s;&|<>()`]*)", normalized):
        env[name] = _expand_vars(val, env)
    bases: List[Path] = [Path(cwd)] if cwd else [Path.cwd()]
    glob_kw: Dict[str, Any] = {}
    if _DOTGLOB_RE.search(normalized) and sys.version_info >= (3, 11):
        glob_kw["include_hidden"] = True
    out: List[Path] = []
    seen = set()

    def _add(p: Path) -> None:
        try:
            rp = p.resolve()
        except (OSError, RuntimeError):
            rp = p
        key = str(rp)
        if key in seen:
            return
        seen.add(key)
        out.append(rp)
        if len(bases) < MAX_PATH_BASES and rp not in bases and rp.is_dir():
            bases.append(rp)

    for raw in _PATH_TOKEN_RE.findall(normalized):
        # `--file=path` / `KEY=path` forms
        for tok in {raw, raw.split("=", 1)[-1]}:
            if not tok or tok.startswith("-") or _URL_TOKEN_RE.match(tok):
                continue
            tok = _expand_vars(tok, env)
            if tok == "~" or tok.startswith("~/"):
                tok = env.get("HOME", os.path.expanduser("~")) + tok[1:]
            elif tok.startswith("~"):
                tok = os.path.expanduser(tok)
            candidates = [Path(tok)] if tok.startswith("/") else [b / tok for b in list(bases)]
            for cand in candidates:
                if _GLOB_CHARS_RE.search(str(cand)):
                    for i, m in enumerate(_glob.iglob(str(cand), **glob_kw)):
                        if i >= MAX_GLOB_MATCHES:
                            break
                        _add(Path(m))
                elif cand.exists():
                    _add(cand)
    return out


def _command_touches_data_dir(paths: List[Path], data_dir: Path) -> bool:
    try:
        resolved_data = data_dir.resolve()
    except OSError:
        resolved_data = data_dir
    protected = [resolved_data / n for n in ("vault.json", ".ner_cache.json", "config.json")]
    for p in paths:
        if p == resolved_data or resolved_data in p.parents:
            return True
        # A parent directory alone (e.g. `cd ~`) is fine; only flag the data dir or its files.
        if any(_same_file(p, prot) for prot in protected):
            return True
    return False


_SENSITIVE_FILE_PAT = re.compile(_SENSITIVE_FILE_RE)


def _command_touches_sensitive_file(paths: List[Path]) -> bool:
    return any(_SENSITIVE_FILE_PAT.search(str(p)) for p in paths)


def _check_protected_plugin_file(
    raw_path: Any,
    cwd: Optional[str],
    data_dir: Path,
    *,
    write: bool = False,
) -> Optional[str]:
    """Return a denial reason if `raw_path` targets protected plugin state (vault.json / config.json)."""
    resolved = _resolve_tool_path(raw_path, cwd)
    if resolved is None:
        return None
    try:
        resolved_data = data_dir.resolve()
    except OSError:
        resolved_data = data_dir

    in_data_dir = resolved == resolved_data or resolved_data in resolved.parents
    name = resolved.name
    # Hardlinks keep the same inode under a different name/directory: compare by inode too.
    if not in_data_dir:
        for prot in ("vault.json", ".ner_cache.json", "config.json"):
            if _same_file(resolved, resolved_data / prot):
                in_data_dir, name = True, prot
                break
    if in_data_dir and name in ("vault.json", ".ner_cache.json"):
        return (
            f"[secret-redact] Refused access to protected plugin vault file ({name}). "
            f"Use `redact_cli.py vault list` for safe metadata."
        )
    if write and in_data_dir and name == "config.json":
        return (
            "[secret-redact] Refused direct agent edit to secret-redact config.json. "
            "Use the Secret Redact dashboard panel or ask the user to update settings."
        )
    return None


def _handle_pre_read_file(args: Dict[str, Any], cwd: Optional[str], vault: RedactVault) -> Optional[Dict[str, Any]]:
    raw_path = args.get("Path") or args.get("path")
    reason = _check_protected_plugin_file(raw_path, cwd, vault.data_dir, write=False)
    if reason:
        append_audit_event(
            vault.data_dir,
            action="blocked",
            event="block_vault_read",
            tool="read_file",
            target=str(raw_path or ""),
            count=1,
            detail="Blocked direct read of protected vault file",
        )
        return _deny(reason)
    return None


def _handle_pre_write_file(args: Dict[str, Any], cwd: Optional[str], vault: RedactVault) -> Optional[Dict[str, Any]]:
    target_path = str(args.get("Path") or "")
    prot_reason = _check_protected_plugin_file(target_path, cwd, vault.data_dir, write=True)
    if prot_reason:
        append_audit_event(
            vault.data_dir,
            action="blocked",
            event="block_plugin_state_write",
            tool="write_file",
            target=target_path,
            count=1,
            detail="Blocked direct write to protected plugin state file",
        )
        return _deny(prot_reason)

    content = args.get("Content")
    if not isinstance(content, str) or PLACEHOLDER_PREFIX not in content:
        return None

    res = restore_text(content, vault)
    if res.unknown_placeholders:
        bad = ", ".join(res.unknown_placeholders)
        append_audit_event(
            vault.data_dir,
            action="blocked",
            event="block_unknown_placeholder",
            tool="write_file",
            target=target_path,
            count=len(res.unknown_placeholders),
            placeholders=res.unknown_placeholders,
            detail="Unknown or modified placeholder in write_file",
        )
        return _deny(
            f"[secret-redact] Refused write_file: unknown or modified placeholder(s): {bad}. "
            f"Use the exact {{{{REDACTED:...}}}} placeholder from read_file."
        )
    if res.restored_count > 0:
        append_audit_event(
            vault.data_dir,
            action="restored",
            event="restore_write",
            tool="write_file",
            target=target_path,
            count=res.restored_count,
            placeholders=res.placeholders,
            fields=["Content"],
        )
        return {
            "decision": "allow",
            "reason": f"[secret-redact] Restored {res.restored_count} secret(s) locally before writing.",
            "overwrite": {"Content": res.text},
        }
    return None


def _handle_pre_edit_file(args: Dict[str, Any], cwd: Optional[str], vault: RedactVault) -> Optional[Dict[str, Any]]:
    overwrite: Dict[str, Any] = {}
    total_restored = 0
    restored_phs: List[str] = []
    unknown: List[str] = []
    target_path = str(args.get("Path") or "")

    prot_reason = _check_protected_plugin_file(target_path, cwd, vault.data_dir, write=True)
    if prot_reason:
        append_audit_event(
            vault.data_dir,
            action="blocked",
            event="block_plugin_state_write",
            tool="edit_file",
            target=target_path,
            count=1,
            detail="Blocked direct edit to protected plugin state file",
        )
        return _deny(prot_reason)

    for key in ("Target", "Replacement"):
        val = args.get(key)
        if isinstance(val, str) and PLACEHOLDER_PREFIX in val:
            res = restore_text(val, vault)
            unknown.extend(u for u in res.unknown_placeholders if u not in unknown)
            restored_phs.extend(p for p in res.placeholders if p not in restored_phs)
            if res.restored_count > 0:
                overwrite[key] = res.text
                total_restored += res.restored_count

    edits = args.get("Edits")
    if isinstance(edits, list):
        new_edits = []
        edits_changed = False
        for item in edits:
            if not isinstance(item, dict):
                new_edits.append(item)
                continue
            new_item = dict(item)
            for key in ("Target", "Replacement"):
                val = item.get(key)
                if isinstance(val, str) and PLACEHOLDER_PREFIX in val:
                    res = restore_text(val, vault)
                    unknown.extend(u for u in res.unknown_placeholders if u not in unknown)
                    restored_phs.extend(p for p in res.placeholders if p not in restored_phs)
                    if res.restored_count > 0:
                        new_item[key] = res.text
                        total_restored += res.restored_count
                        edits_changed = True
            new_edits.append(new_item)
        if edits_changed:
            overwrite["Edits"] = new_edits

    if unknown:
        bad = ", ".join(unknown)
        append_audit_event(
            vault.data_dir,
            action="blocked",
            event="block_unknown_placeholder",
            tool="edit_file",
            target=target_path,
            count=len(unknown),
            placeholders=unknown,
            detail="Unknown or modified placeholder in edit_file",
        )
        return _deny(
            f"[secret-redact] Refused edit_file: unknown or modified placeholder(s): {bad}. "
            f"Keep {{{{REDACTED:...}}}} placeholders verbatim."
        )
    if total_restored > 0:
        append_audit_event(
            vault.data_dir,
            action="restored",
            event="restore_edit",
            tool="edit_file",
            target=target_path,
            count=total_restored,
            placeholders=restored_phs,
            fields=list(overwrite.keys()),
        )
        return {
            "decision": "allow",
            "reason": f"[secret-redact] Restored {total_restored} secret(s) locally before editing.",
            "overwrite": overwrite,
        }
    return None


def _parse_direct_cli_tokens(cmd: str) -> Optional[List[str]]:
    """Strictly parse a single-command `python3 .../redact_cli.py ...` invocation with no shell operators."""
    stripped = cmd.strip()
    if not stripped or re.search(r"[;&|`$\n<>#]", stripped):
        return None
    try:
        tokens = shlex.split(stripped)
    except ValueError:
        return None
    # Skip leading KEY=VALUE env assignments (e.g. SECRET_REDACT_DATA_DIR=...)
    idx = 0
    while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx]):
        idx += 1
    rest = tokens[idx:]
    if len(rest) < 3:
        return None
    py_name = Path(rest[0]).name
    if py_name not in ("python", "python3"):
        return None
    if Path(rest[1]).name != "redact_cli.py":
        return None
    return rest[2:]


def _is_safe_readonly_cli_command(cmd: str, data_dir: Path) -> bool:
    sub = _parse_direct_cli_tokens(cmd)
    if sub is None:
        return False
    if sub == ["config", "show"] or sub == ["vault", "list"]:
        return True
    if len(sub) == 2 and sub[0] == "test":
        # Never allow `test` against vault.json or data_dir
        if _check_protected_plugin_file(sub[1], None, data_dir, write=False):
            return False
        return True
    return False


def _is_mutating_cli_command(cmd: str) -> bool:
    sub = _parse_direct_cli_tokens(cmd)
    if sub is None:
        return False
    if sub[0] == "config" and len(sub) >= 2 and sub[1] in ("init", "set", "add-word", "allow"):
        return True
    if sub == ["vault", "clear"]:
        return True
    return False


def _is_secret_dump_command(cmd: str, data_dir: Path, paths: Optional[List[Path]] = None) -> bool:
    if _is_safe_readonly_cli_command(cmd, data_dir):
        return False
    for pat in SECRET_CMD_PATTERNS:
        if pat.search(cmd):
            return True
    # Catch globbed / quoted / $VAR forms (e.g. `cat .e*`) by checking expanded paths.
    return _command_touches_sensitive_file(paths or [])


def _wrap_cmd_with_mask(
    cmd: str,
    vault: RedactVault,
    *,
    audit_target: str = "",
    config_mode: bool = False,
    scrub_placeholders: Optional[List[str]] = None,
) -> str:
    cli_path = shlex.quote(str(SCRIPT_DIR / "redact_cli.py"))
    data_dir = shlex.quote(str(vault.data_dir))
    flags: List[str] = []
    if audit_target:
        flags.append(f"--audit-tool run_command --audit-target {shlex.quote(audit_target[:120])}")
    if config_mode:
        flags.append("--config-mode")
    if scrub_placeholders:
        ids: List[str] = []
        for ph in scrub_placeholders:
            m = PLACEHOLDER_RE.fullmatch(ph)
            if m and m.group(2) not in ids:
                ids.append(m.group(2))
        if ids:
            flags.append(f"--scrub-ids {shlex.quote(','.join(ids))}")
    flag_str = (" " + " ".join(flags)) if flags else ""
    # Put a newline before `}` so trailing `# comments` in `cmd` do not swallow the closing brace.
    return (
        f"set -o pipefail; {{\n{cmd}\n}} 2>&1 | "
        f"SECRET_REDACT_DATA_DIR={data_dir} python3 {cli_path} mask{flag_str}"
    )


def _handle_pre_run_command(
    args: Dict[str, Any],
    vault: RedactVault,
    cfg: Dict[str, Any],
    cwd: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    cmd = args.get("CommandLine")
    if not isinstance(cmd, str) or not cmd.strip():
        return None

    original_cmd_preview = cmd[:120]
    data_dir_str = str(vault.data_dir)
    is_safe_ro_cli = _is_safe_readonly_cli_command(cmd, vault.data_dir)
    run_cwd = args.get("Cwd") if isinstance(args.get("Cwd"), str) else cwd
    # Expand once; reused by the data-dir guard and the sensitive-file check below.
    cmd_paths = [] if is_safe_ro_cli else _expand_command_paths(cmd, run_cwd)

    # 1. Hard-block any shell access to vault.json, plugin data dir, or redact_engine internals.
    if not is_safe_ro_cli and (
        _PROTECTED_DATA_CMD_RE.search(cmd)
        or (data_dir_str and data_dir_str in cmd)
        or _command_touches_data_dir(cmd_paths, vault.data_dir)
    ):
        append_audit_event(
            vault.data_dir,
            action="blocked",
            event="block_vault_access",
            tool="run_command",
            target=original_cmd_preview,
            count=1,
            detail="Blocked shell access to protected secret-redact vault/data directory",
        )
        return _deny(
            "[secret-redact] Refused run_command: direct shell access to vault.json / plugin data directory "
            "or redact_engine internals is forbidden."
        )

    # 2. Control any shell invocation mentioning redact_cli.py outside the strict read-only allowlist.
    if "redact_cli.py" in cmd and not is_safe_ro_cli:
        if _is_mutating_cli_command(cmd):
            return {
                "decision": "force_ask",
                "reason": (
                    "[secret-redact] Modifying secret-redact config/vault via CLI requires explicit user approval."
                ),
            }
        append_audit_event(
            vault.data_dir,
            action="blocked",
            event="block_cli_abuse",
            tool="run_command",
            target=original_cmd_preview,
            count=1,
            detail="Blocked unsafe or chained redact_cli.py invocation",
        )
        return _deny(
            "[secret-redact] Refused run_command: only direct read-only `redact_cli.py config show | vault list | test <file>` "
            "commands are allowed without approval."
        )

    is_daemon = bool(args.get("IsDaemon"))
    is_secret_dump = cfg.get("block_secret_commands", True) and _is_secret_dump_command(cmd, vault.data_dir, cmd_paths)
    secret_mode = str(cfg.get("secret_command_mode", "mask")).strip().lower()

    if is_secret_dump and (secret_mode == "block" or is_daemon):
        append_audit_event(
            vault.data_dir,
            action="blocked",
            event="block_secret_command",
            tool="run_command",
            target=original_cmd_preview,
            count=1,
            detail="Blocked direct shell dump of secrets/env" + (" (daemon)" if is_daemon else ""),
        )
        return _deny(
            "[secret-redact] Blocked direct shell dump of .env/private keys/environment variables. "
            "Use read_file (which automatically redacts secrets)."
        )

    changed = False
    restored_phs: List[str] = []
    reasons: List[str] = []

    if PLACEHOLDER_PREFIX in cmd:
        res = restore_text(cmd, vault)
        if res.unknown_placeholders:
            bad = ", ".join(res.unknown_placeholders)
            append_audit_event(
                vault.data_dir,
                action="blocked",
                event="block_unknown_placeholder",
                tool="run_command",
                target=original_cmd_preview,
                count=len(res.unknown_placeholders),
                placeholders=res.unknown_placeholders,
                detail="Unknown placeholder in run_command",
            )
            return _deny(
                f"[secret-redact] Refused run_command: unknown or modified placeholder(s): {bad}."
            )
        if res.restored_count > 0:
            if is_daemon:
                append_audit_event(
                    vault.data_dir,
                    action="blocked",
                    event="block_daemon_restore",
                    tool="run_command",
                    target=original_cmd_preview,
                    count=res.restored_count,
                    placeholders=res.placeholders,
                    detail="Blocked restoring secrets into a background daemon command",
                )
                return _deny(
                    "[secret-redact] Refused run_command: cannot restore plaintext secrets into a background "
                    "daemon command (IsDaemon=true), as daemon logs cannot be output-masked."
                )
            cmd = res.text
            changed = True
            restored_phs = list(res.placeholders)
            reasons.append(f"restored {res.restored_count} secret(s)")
            append_audit_event(
                vault.data_dir,
                action="restored",
                event="restore_command",
                tool="run_command",
                target=original_cmd_preview,
                count=res.restored_count,
                placeholders=res.placeholders,
                fields=["CommandLine"],
            )

    should_mask_secret_dump = is_secret_dump and secret_mode != "off" and not is_daemon
    should_mask_restored_echo = bool(restored_phs) and not is_daemon
    should_wrap_all = bool(cfg.get("wrap_commands", False)) and not is_daemon and not is_safe_ro_cli

    if should_mask_secret_dump or should_mask_restored_echo or should_wrap_all:
        cmd = _wrap_cmd_with_mask(
            cmd,
            vault,
            audit_target=original_cmd_preview,
            config_mode=should_mask_secret_dump,
            scrub_placeholders=restored_phs or None,
        )
        changed = True
        if should_mask_secret_dump:
            reasons.append("masked sensitive command output (keys preserved, secret values redacted)")
        elif should_mask_restored_echo:
            reasons.append("masked stdout/stderr to prevent restored secret echo")
        else:
            reasons.append("wrapped output with redactor")

    if changed:
        return {
            "decision": "allow",
            "reason": f"[secret-redact] {', '.join(reasons)}.",
            "overwrite": {"CommandLine": cmd},
        }
    return None


def _handle_pre_tool_use(payload: Dict[str, Any], vault: RedactVault, cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    tool_call = payload.get("toolCall") or {}
    name = tool_call.get("name")
    args = tool_call.get("args") or {}
    cwd = payload.get("cwd")

    if name == "read_file":
        return _handle_pre_read_file(args, cwd, vault)
    if name == "write_file":
        return _handle_pre_write_file(args, cwd, vault)
    if name == "edit_file":
        return _handle_pre_edit_file(args, cwd, vault)
    if name == "run_command":
        return _handle_pre_run_command(args, vault, cfg, cwd)
    return None


def _handle_pre_invocation(payload: Dict[str, Any], vault: RedactVault, cfg: Dict[str, Any]) -> Dict[str, Any]:
    if not cfg.get("guard_user_prompt", True):
        return {}
    if payload.get("invocationNum", 0) != 0:
        return {}

    user_input = payload.get("lastUserInput") or ""
    if not isinstance(user_input, str) or not user_input.strip():
        return {}

    found = detect_secrets(user_input, cfg)
    if not found:
        return {}

    kinds = sorted({k for k, _ in found})
    kinds_str = ", ".join(kinds)
    append_audit_event(
        vault.data_dir,
        action="blocked",
        event="block_user_prompt",
        tool="PreInvocation",
        target="chat prompt",
        count=len(found),
        kinds=kinds,
        detail="Blocked raw secret pasted in user prompt",
    )
    msg = (
        f"[secret-redact] Blocked before sending to model: detected {len(found)} potential secret(s) "
        f"({kinds_str}) in your message. Please remove raw secrets from chat, or keep them in a local "
        f"file and let the agent use `read_file` (which redacts and restores them automatically). "
        f"If this is a false positive, add it to `allowlist` in your secret-redact config."
    )
    return {
        "terminationBehavior": "terminate",
        "injectSteps": [{"errorMessage": {"userMessage": msg}}],
    }


def main() -> None:
    raw = sys.stdin.read()
    if not raw.strip():
        return
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return

    event = payload.get("hookEventName", "")
    data_dir = resolve_data_dir()
    cfg = load_config(data_dir)
    if not cfg.get("enabled", True):
        if event != "PreToolUse":
            print("{}")
        return

    vault = RedactVault(data_dir)

    if event == "PreToolUse":
        out = _handle_pre_tool_use(payload, vault, cfg)
        if out is not None:
            print(json.dumps(out, ensure_ascii=False))
        return

    if event == "PostToolUse":
        out = _handle_post_tool_use(payload, vault, cfg)
    elif event == "PreInvocation":
        out = _handle_pre_invocation(payload, vault, cfg)
    else:
        out = {}

    print(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
