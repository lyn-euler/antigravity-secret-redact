#!/usr/bin/env python3
"""Core local bidirectional secret redaction & restoration engine.

Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

PLACEHOLDER_PREFIX = "{{REDACTED:"
PLACEHOLDER_RE = re.compile(r"\{\{REDACTED:([A-Z0-9_]+):([0-9a-f]{8})\}\}")

DEFAULT_CONFIG: Dict[str, Any] = {
    "enabled": True,
    "guard_user_prompt": True,
    "block_secret_commands": True,
    "secret_command_mode": "mask",  # "mask" (auto-redact stdout, keep keys) or "block" (hard deny)
    "wrap_commands": False,
    "redact_email": False,
    "redact_phone_cn": False,
    "local_model_enabled": False,
    "local_model_mode": "ner",  # "ner" (POST /detect) or "openai" (OpenAI-compatible /v1/chat/completions)
    "local_model_url": "http://127.0.0.1:18421/detect",
    "local_model_name": "",
    "local_model_threshold": 0.8,
    "local_model_timeout_ms": 1500,
    "local_model_max_chars": 16000,
    "local_model_allow_remote": False,
    "vault_ttl_days": 30,
    "vault_max_entries": 2000,
    "custom_words": [],
    "custom_patterns": [],
    "allowlist": [],
    "skip_paths": [".git/objects/", "node_modules/"],
}

TRIVIAL_VALUES = {
    "",
    "true",
    "false",
    "null",
    "none",
    "nil",
    "undefined",
    "changeme",
    "change_me",
    "replace_me",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your-secret",
    "your_token",
    "your-token",
    "your_password",
    "your-password",
    "example",
    "test",
    "dummy",
    "placeholder",
    "secret",
    "password",
    "token",
    "redacted",
}


def resolve_data_dir() -> Path:
    """Resolve persistent storage directory for config and vault."""
    override = os.environ.get("SECRET_REDACT_DATA_DIR")
    if override:
        path = Path(override).expanduser()
    elif os.environ.get("PLUGIN_DATA"):
        path = Path(os.environ["PLUGIN_DATA"]).expanduser()
    else:
        path = Path.home() / ".gemini" / "antigravity" / "plugin_data" / "secret-redact"
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def load_config(data_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Load user configuration merged with defaults."""
    base = data_dir or resolve_data_dir()
    cfg = dict(DEFAULT_CONFIG)
    cfg_path = base / "config.json"
    if cfg_path.is_file():
        try:
            user_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(user_cfg, dict):
                cfg.update(user_cfg)
        except (OSError, json.JSONDecodeError):
            pass
    return cfg


def save_config(cfg: Dict[str, Any], data_dir: Optional[Path] = None) -> Path:
    """Atomically save configuration to config.json with an exclusive file lock."""
    base = data_dir or resolve_data_dir()
    cfg_path = base / "config.json"
    lock_path = base / ".config.lock"
    base.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            _atomic_write_json(cfg_path, cfg, mode=0o600)
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
    return cfg_path


def _atomic_write_json(target: Path, payload: Dict[str, Any], mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".tmp_", suffix=".json")
    try:
        os.chmod(tmp_name, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def make_safe_preview(value: str) -> str:
    """Return a heavily masked preview so users can tell keys apart without exposing secrets."""
    s = value.strip()
    if "BEGIN " in s and "PRIVATE KEY" in s:
        return f"PEM PRIVATE KEY ({len(s)} chars)"
    n = len(s)
    if n >= 14:
        return f"{s[:4]}••••{s[-4:]}"
    if n >= 8:
        return f"{s[:2]}••••{s[-2:]}"
    return f"••••({n})"


class RedactVault:
    """File-locked local vault mapping deterministic placeholders to real values."""

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.data_dir = data_dir or resolve_data_dir()
        self.vault_path = self.data_dir / "vault.json"
        self.lock_path = self.data_dir / ".vault.lock"

    def _load_unlocked(self) -> Dict[str, Any]:
        if self.vault_path.is_file():
            try:
                data = json.loads(self.vault_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and "salt" in data and "placeholders" in data:
                    data.setdefault("meta", {})
                    return data
            except (OSError, json.JSONDecodeError):
                pass
        return {
            "version": 1,
            "salt": secrets.token_hex(32),
            "placeholders": {},
            "meta": {},
        }

    def _make_placeholder(self, salt: str, kind: str, value: str, nonce: int = 0) -> str:
        msg = f"{kind}:{value}" if nonce == 0 else f"{kind}:{value}#{nonce}"
        digest = hmac.new(
            salt.encode("utf-8"),
            msg.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:8]
        return f"{{{{REDACTED:{kind}:{digest}}}}}"

    def _with_lock(self, fn: Callable[[Dict[str, Any]], Tuple[Any, bool]]) -> Any:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        with open(self.lock_path, "a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                data = self._load_unlocked()
                result, dirty = fn(data)
                if dirty:
                    _atomic_write_json(self.vault_path, data, mode=0o600)
                return result
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def store_many(
        self,
        pairs: Iterable[Tuple[str, str]],
        *,
        ttl_days: int = 30,
        max_entries: int = 2000,
    ) -> Dict[Tuple[str, str], str]:
        """Store (kind, value) pairs and return mapping to placeholders."""
        items = list(pairs)
        if not items:
            return {}

        def _op(data: Dict[str, Any]) -> Tuple[Dict[Tuple[str, str], str], bool]:
            salt = data["salt"]
            placeholders = data["placeholders"]
            meta = data["meta"]
            dirty = not self.vault_path.is_file()
            out: Dict[Tuple[str, str], str] = {}
            now = int(time.time())

            # Optional TTL pruning of stale entries (by last_used_at, falling back to created_at)
            if ttl_days > 0 and placeholders:
                cutoff = now - ttl_days * 86400
                expired = [
                    k
                    for k in list(placeholders.keys())
                    if (meta.get(k, {}).get("last_used_at") or meta.get(k, {}).get("created_at") or now) < cutoff
                ]
                for k in expired:
                    placeholders.pop(k, None)
                    meta.pop(k, None)
                    dirty = True

            for kind, value in items:
                nonce = 0
                while True:
                    ph = self._make_placeholder(salt, kind, value, nonce=nonce)
                    existing = placeholders.get(ph)
                    if existing is None or existing == value:
                        break
                    nonce += 1
                if ph not in placeholders:
                    placeholders[ph] = value
                    meta[ph] = {
                        "kind": kind,
                        "preview": make_safe_preview(value),
                        "created_at": now,
                        "last_used_at": now,
                    }
                    dirty = True
                else:
                    info = meta.setdefault(
                        ph,
                        {"kind": kind, "preview": make_safe_preview(value), "created_at": now},
                    )
                    if (info.get("last_used_at") or 0) < now - 60:
                        info["last_used_at"] = now
                        dirty = True
                out[(kind, value)] = ph

            # Optional max_entries cap (evict least-recently-used entries not in the current batch)
            if max_entries > 0 and len(placeholders) > max_entries:
                keep = set(out.values())
                victims = sorted(
                    (k for k in placeholders.keys() if k not in keep),
                    key=lambda k: meta.get(k, {}).get("last_used_at") or meta.get(k, {}).get("created_at") or 0,
                )
                excess = len(placeholders) - max_entries
                for k in victims[:excess]:
                    placeholders.pop(k, None)
                    meta.pop(k, None)
                    dirty = True

            return out, dirty

        return self._with_lock(_op)

    def touch(self, used_placeholders: Iterable[str]) -> None:
        """Refresh last_used_at for placeholders that were just restored."""
        phs = list(used_placeholders)
        if not phs:
            return

        def _op(data: Dict[str, Any]) -> Tuple[None, bool]:
            now = int(time.time())
            meta = data.get("meta", {})
            dirty = False
            for ph in phs:
                if ph in data["placeholders"]:
                    info = meta.setdefault(ph, {"kind": "UNKNOWN", "created_at": now})
                    if (info.get("last_used_at") or 0) < now - 60:
                        info["last_used_at"] = now
                        dirty = True
            return None, dirty

        self._with_lock(_op)

    def lookup_all(self) -> Dict[str, str]:
        """Return a snapshot copy of placeholder -> real_value."""

        def _op(data: Dict[str, Any]) -> Tuple[Dict[str, str], bool]:
            return dict(data["placeholders"]), False

        return self._with_lock(_op)

    def list_entries(self) -> List[Dict[str, Any]]:
        """Return safe metadata about stored placeholders (never raw secrets)."""

        def _op(data: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], bool]:
            entries = []
            meta = data.get("meta", {})
            for ph, val in data["placeholders"].items():
                info = meta.get(ph, {})
                entries.append(
                    {
                        "placeholder": ph,
                        "kind": info.get("kind", "UNKNOWN"),
                        "preview": info.get("preview") or make_safe_preview(val),
                        "length": len(val),
                        "created_at": info.get("created_at"),
                    }
                )
            return entries, False

        return self._with_lock(_op)

    def clear(self) -> int:
        """Remove all stored mappings and rotate salt. Returns removed count."""

        def _op(data: Dict[str, Any]) -> Tuple[int, bool]:
            count = len(data["placeholders"])
            data["placeholders"] = {}
            data["meta"] = {}
            data["salt"] = secrets.token_hex(32)
            return count, True

        return self._with_lock(_op)


@dataclass
class DetectionRule:
    kind: str
    pattern: re.Pattern[str]
    group: int = 0


def _build_rules(cfg: Dict[str, Any]) -> List[DetectionRule]:
    rules: List[DetectionRule] = [
        # 0. Copied/hardlinked vault.json content: `"{{REDACTED:KIND:id}}": "<plaintext>"`.
        #    Featureless passwords would otherwise survive every other rule.
        DetectionRule(
            "VAULT_ENTRY",
            re.compile(r'"\{\{REDACTED:[A-Z0-9_]+:[0-9a-f]{8}\}\}"\s*:\s*"((?:[^"\\]|\\.)+)"'),
            group=1,
        ),
        # 1. PEM private keys (multi-line)
        DetectionRule(
            "PRIVATE_KEY",
            re.compile(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z0-9 ]*PRIVATE KEY-----"
            ),
        ),
        # 2. Well-known API keys / tokens
        DetectionRule(
            "ANTHROPIC_KEY",
            re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        ),
        DetectionRule(
            "OPENAI_KEY",
            re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b"),
        ),
        DetectionRule(
            "GOOGLE_API_KEY",
            re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        ),
        DetectionRule(
            "GITHUB_TOKEN",
            re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
        ),
        DetectionRule(
            "GITLAB_TOKEN",
            re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
        ),
        DetectionRule(
            "AWS_ACCESS_KEY",
            re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ),
        DetectionRule(
            "SLACK_TOKEN",
            re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        ),
        DetectionRule(
            "STRIPE_KEY",
            re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b"),
        ),
        DetectionRule(
            "HF_TOKEN",
            re.compile(r"\bhf_[A-Za-z0-9]{25,}\b"),
        ),
        DetectionRule(
            "XAI_KEY",
            re.compile(r"\bxai-[A-Za-z0-9]{20,}\b"),
        ),
        DetectionRule(
            "GROQ_KEY",
            re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
        ),
        DetectionRule(
            "NPM_TOKEN",
            re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
        ),
        DetectionRule(
            "PYPI_TOKEN",
            re.compile(r"\bpypi-[A-Za-z0-9_-]{30,}\b"),
        ),
        DetectionRule(
            "SENDGRID_KEY",
            re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
        ),
        DetectionRule(
            "WEBHOOK_URL",
            re.compile(
                r"https://(?:"
                r"hooks\.slack\.com/services/[A-Za-z0-9/_-]{16,}"
                r"|(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{20,}"
                r"|open\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/[A-Za-z0-9_-]{12,}"
                r"|oapi\.dingtalk\.com/robot/send\?access_token=[A-Za-z0-9]{20,}"
                r")"
            ),
        ),
        DetectionRule(
            "JWT_TOKEN",
            re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        ),
        # 3. URL credentials (captures password only)
        DetectionRule(
            "URL_PASSWORD",
            re.compile(
                r"\b(?:postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqp|amqps|https?)://[^:\s/@]+:([^@\s/\"'`]{4,})@"
            ),
            group=1,
        ),
        # 4. Authorization header bearer/basic tokens (captures token only)
        DetectionRule(
            "AUTH_TOKEN",
            re.compile(
                r"(?i)\bAuthorization\s*[:=]\s*['\"]?(?:Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{16,})['\"]?"
            ),
            group=1,
        ),
        # 5. Sensitive key=value / JSON / YAML assignments (captures value only)
        DetectionRule(
            "ENV_SECRET",
            re.compile(
                r"""(?ix)
                (?:^|[\s,{])
                ['"]?
                (?:[A-Z0-9_.-]*?(?:
                    API[_-]?KEY |
                    SECRET(?:[_-]?KEY)? |
                    ACCESS[_-]?TOKEN |
                    AUTH[_-]?TOKEN |
                    REFRESH[_-]?TOKEN |
                    CLIENT[_-]?SECRET |
                    PRIVATE[_-]?KEY |
                    PASSWORD |
                    PASSWD |
                    DB[_-]?PASS(?:WORD)? |
                    SIGNING[_-]?KEY |
                    ENCRYPTION[_-]?KEY |
                    WEBHOOK[_-]?SECRET |
                    BEARER[_-]?TOKEN |
                    DSN |
                    CONN(?:ECTION)?[_-]?STR(?:ING)? |
                    CREDENTIAL(?:S)? |
                    SALT |
                    PAT
                ))
                ['"]?
                \s*[:=]\s*
                (['"]?)([^\s'"`,;}\])#]{6,})\1
                """
            ),
            group=2,
        ),
    ]

    if cfg.get("redact_email"):
        rules.append(
            DetectionRule(
                "EMAIL",
                re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
            )
        )

    if cfg.get("redact_phone_cn"):
        rules.append(
            DetectionRule(
                "PHONE_CN",
                re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"),
            )
        )

    for entry in cfg.get("custom_patterns", []) or []:
        if not isinstance(entry, dict):
            continue
        pat = entry.get("pattern")
        kind = re.sub(r"[^A-Z0-9_]", "_", str(entry.get("kind", "CUSTOM")).upper()) or "CUSTOM"
        if not pat:
            continue
        try:
            rules.append(DetectionRule(kind, re.compile(pat), group=int(entry.get("group", 0))))
        except re.error:
            continue

    custom_words = [
        str(w) for w in (cfg.get("custom_words", []) or []) if isinstance(w, str) and len(w) >= 3
    ]
    if custom_words:
        custom_words.sort(key=len, reverse=True)
        escaped = "|".join(re.escape(w) for w in custom_words)
        rules.append(DetectionRule("CUSTOM_WORD", re.compile(escaped)))

    return rules


_CONFIG_FILE_EXTS = {".env", ".ini", ".properties", ".conf", ".cfg", ".toml", ".yaml", ".yml"}


def _is_config_file(file_path: str) -> bool:
    if not file_path:
        return False
    name = Path(file_path).name.lower()
    if name == ".env" or name.startswith(".env."):
        return True
    return Path(file_path).suffix.lower() in _CONFIG_FILE_EXTS


_CODE_ATTR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
_CODE_CALL_OR_INDEX_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_.]*\([^)]*\)?|[A-Za-z_][A-Za-z0-9_.]*\[[^\]]*\]?)$"
)


def _is_code_expr_value(val: str, next_char: str) -> bool:
    if _CODE_ATTR_RE.match(val):
        return True
    if _CODE_CALL_OR_INDEX_RE.match(val):
        # For unclosed `func(` or `obj[` (where ENV_SECRET stopped before `)` / `"` / `]`),
        # require the immediately following char in source text to confirm it's a call/subscript,
        # so real passwords like `Pass(word123` are NOT skipped.
        if "(" in val and ")" not in val:
            return next_char in (")", "'", '"')
        if "[" in val and "]" not in val:
            return next_char in ("]", "'", '"')
        return True
    return False


def _is_ignored_value(
    value: str,
    allowlist: List[str],
    *,
    kind: str = "",
    quoted: bool = False,
    has_assign_space: bool = False,
    next_char: str = "",
    is_config: bool = False,
) -> bool:
    if not value or PLACEHOLDER_PREFIX in value:
        return True
    stripped = value.strip()
    low = stripped.lower()
    if low in TRIVIAL_VALUES:
        return True
    # Skip template/env variable references like ${API_KEY}, $API_KEY, {{var}}, <YOUR_KEY>
    if (
        (stripped.startswith("${") and stripped.endswith("}"))
        or (stripped.startswith("$") and stripped[1:].replace("_", "").isalnum())
        or (stripped.startswith("{{") and stripped.endswith("}}"))
        or (stripped.startswith("<") and stripped.endswith(">"))
        or set(stripped) <= {"*", "x", "X", "."}
    ):
        return True
    # For unquoted ENV_SECRET assignments in non-config files with spaced operators
    # (e.g. `password = user.password`, `access_token = get_token()`), skip obvious code expressions.
    if (
        kind == "ENV_SECRET"
        and not quoted
        and not is_config
        and has_assign_space
        and _is_code_expr_value(stripped, next_char)
    ):
        return True
    for allowed in allowlist:
        if allowed and (stripped == allowed or stripped.startswith(allowed)):
            return True
    return False


@dataclass
class RedactResult:
    text: str
    count: int = 0
    kinds: List[str] = field(default_factory=list)
    placeholders: List[str] = field(default_factory=list)
    model_count: int = 0


@dataclass
class RestoreResult:
    text: str
    restored_count: int = 0
    placeholders: List[str] = field(default_factory=list)
    unknown_placeholders: List[str] = field(default_factory=list)


MAX_AUDIT_ENTRIES = 10000
_AUDIT_COMPACT_BYTES = 4 * 1024 * 1024  # Compact when audit.jsonl exceeds ~4 MB
_AUDIT_TARGET_BYTES = 2 * 1024 * 1024   # Trim down to ~2 MB so compaction doesn't thrash
MAX_LOCAL_MODEL_TIMEOUT_S = 5.0
NER_CACHE_TTL_S = 300
NER_CACHE_MAX_ENTRIES = 64


def append_audit_event(
    data_dir: Path,
    *,
    action: str,
    event: str,
    tool: str,
    target: str = "",
    count: int = 0,
    kinds: Optional[List[str]] = None,
    placeholders: Optional[List[str]] = None,
    fields: Optional[List[str]] = None,
    detail: str = "",
) -> None:
    """Append a safe metadata-only audit entry to audit.jsonl (never stores raw secrets)."""
    audit_path = data_dir / "audit.jsonl"
    lock_path = data_dir / ".audit.lock"
    entry = {
        "ts": int(time.time() * 1000),
        "action": action,
        "event": event,
        "tool": tool,
        "target": target[:240] if target else "",
        "count": int(count),
        "kinds": list(kinds or []),
        "placeholders": list(placeholders or [])[:20],
        "fields": list(fields or []),
        "detail": detail[:240] if detail else "",
    }
    data_dir.mkdir(parents=True, exist_ok=True)
    line_out = json.dumps(entry, ensure_ascii=False) + "\n"
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            # Fast O(1) append; only compact/truncate when file grows large.
            fd = os.open(str(audit_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.chmod(audit_path, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line_out)
                fh.flush()

            try:
                needs_compact = audit_path.stat().st_size > _AUDIT_COMPACT_BYTES
            except OSError:
                needs_compact = False

            if needs_compact:
                try:
                    lines = audit_path.read_text(encoding="utf-8").splitlines()
                except OSError:
                    lines = []
                # Keep newest lines within BOTH MAX_AUDIT_ENTRIES and _AUDIT_TARGET_BYTES
                if len(lines) > MAX_AUDIT_ENTRIES:
                    lines = lines[-MAX_AUDIT_ENTRIES:]
                kept: List[str] = []
                total_b = 0
                for ln in reversed(lines):
                    b = len(ln.encode("utf-8")) + 1
                    if total_b + b > _AUDIT_TARGET_BYTES and kept:
                        break
                    kept.append(ln)
                    total_b += b
                kept.reverse()
                tmp_fd, tmp_name = tempfile.mkstemp(dir=str(data_dir), prefix=".tmp_audit_", suffix=".jsonl")
                try:
                    os.chmod(tmp_name, 0o600)
                    with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                        fh.write("\n".join(kept) + "\n")
                        fh.flush()
                    os.replace(tmp_name, audit_path)
                except Exception:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                    raise
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def read_audit_events(data_dir: Path, limit: int = 200) -> List[Dict[str, Any]]:
    """Read recent audit entries newest-first."""
    audit_path = data_dir / "audit.jsonl"
    if not audit_path.is_file():
        return []
    try:
        lines = audit_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    entries: List[Dict[str, Any]] = []
    for line in reversed(lines):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                entries.append(obj)
                if len(entries) >= limit:
                    break
        except json.JSONDecodeError:
            continue
    return entries


def clear_audit_events(data_dir: Path) -> int:
    """Clear audit.jsonl under an exclusive lock and return number of removed entries."""
    audit_path = data_dir / "audit.jsonl"
    lock_path = data_dir / ".audit.lock"
    if not audit_path.is_file():
        return 0
    data_dir.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            if not audit_path.is_file():
                return 0
            count = sum(1 for l in audit_path.read_text(encoding="utf-8").splitlines() if l.strip())
            audit_path.unlink(missing_ok=True)
            return count
        except OSError:
            return 0
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


_CODE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CAMEL_OR_SNAKE_RE = re.compile(r"(?:^[a-z]+(?:[A-Z][a-z0-9]+)+$|^[a-zA-Z0-9]+_[a-zA-Z0-9_]+$|^[A-Z0-9_]{3,}$)")


def _looks_like_code_identifier(value: str, kind: str) -> bool:
    """Filter obvious code identifiers when a local NER model flags PERSON/ORG/LOCATION."""
    if kind not in {"PERSON", "ORG", "ORGANIZATION", "LOCATION", "ADDRESS", "NAME"}:
        return False
    s = value.strip()
    if _CAMEL_OR_SNAKE_RE.match(s):
        return True
    # Single short lowercase ASCII word is almost never a real person/org in source code.
    if _CODE_IDENT_RE.match(s) and s.islower() and len(s) <= 16:
        return True
    return False


_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in _LOOPBACK_HOSTS


def _urlopen_local(req: urllib.request.Request, timeout: float, allow_remote: bool = False):
    """Open a local model URL, bypassing HTTP(S)_PROXY for loopback addresses.

    Rejects non-loopback URLs unless `allow_remote` is explicitly True to prevent
    accidental plaintext exfiltration.
    """
    is_loopback = _is_loopback_url(req.full_url)
    if not is_loopback and not allow_remote:
        raise ValueError(
            "Refused non-loopback local_model_url (set local_model_allow_remote=true to allow)"
        )
    if is_loopback:
        return _DIRECT_OPENER.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def _call_ner_endpoint(text: str, cfg: Dict[str, Any]) -> Optional[List[Tuple[int, int, str, str]]]:
    url = str(cfg.get("local_model_url") or "").strip()
    if not url:
        return None
    threshold = float(cfg.get("local_model_threshold", 0.8))
    timeout_s = max(0.2, min(MAX_LOCAL_MODEL_TIMEOUT_S, float(cfg.get("local_model_timeout_ms", 1500)) / 1000.0))
    allow_remote = bool(cfg.get("local_model_allow_remote", False))
    payload = json.dumps({"text": text, "threshold": threshold}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with _urlopen_local(req, timeout=timeout_s, allow_remote=allow_remote) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
        return None

    spans: List[Tuple[int, int, str, str]] = []
    for item in body.get("spans") or []:
        if not isinstance(item, dict):
            continue
        score = float(item.get("score", 1.0))
        if score < threshold:
            continue
        start = item.get("start")
        end = item.get("end")
        if not isinstance(start, int) or not isinstance(end, int):
            continue
        if start < 0 or end <= start or end > len(text):
            continue
        raw_kind = str(item.get("kind") or item.get("label") or "MODEL_PII").upper()
        kind = re.sub(r"[^A-Z0-9_]", "_", raw_kind).strip("_") or "MODEL_PII"
        val = text[start:end]
        if len(val.strip()) < 2 or _looks_like_code_identifier(val, kind):
            continue
        spans.append((start, end, f"ML_{kind}" if not kind.startswith("ML_") else kind, val))
    return spans


def _call_openai_endpoint(text: str, cfg: Dict[str, Any]) -> Optional[List[Tuple[int, int, str, str]]]:
    url = str(cfg.get("local_model_url") or "").strip()
    model = str(cfg.get("local_model_name") or "").strip()
    if not url or not model:
        return None
    threshold = float(cfg.get("local_model_threshold", 0.8))
    timeout_s = max(0.3, min(MAX_LOCAL_MODEL_TIMEOUT_S, float(cfg.get("local_model_timeout_ms", 1500)) / 1000.0))
    allow_remote = bool(cfg.get("local_model_allow_remote", False))
    prompt = (
        "Extract sensitive PII or secrets from the text below (person names, private addresses, "
        "ID numbers, bank cards, internal passwords, tokens). Ignore code variable/function names. "
        'Return JSON ONLY: {"items":[{"text":"exact substring","kind":"PERSON|ADDRESS|ID_NUMBER|SECRET","score":0.95}]}\n\n'
        f"TEXT:\n{text}"
    )
    payload = json.dumps(
        {
            "model": model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "user", "content": prompt}],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with _urlopen_local(req, timeout=timeout_s, allow_remote=allow_remote) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        content = body["choices"][0]["message"]["content"]
        parsed = json.loads(content)
    except Exception:
        return None

    spans: List[Tuple[int, int, str, str]] = []
    for item in parsed.get("items") or []:
        if not isinstance(item, dict):
            continue
        val = str(item.get("text") or "")
        score = float(item.get("score", 0.85))
        if len(val) < 2 or score < threshold:
            continue
        raw_kind = str(item.get("kind") or "PII").upper()
        kind = re.sub(r"[^A-Z0-9_]", "_", raw_kind).strip("_") or "PII"
        if _looks_like_code_identifier(val, kind):
            continue
        # Locate all exact occurrences in text
        pos = 0
        while True:
            idx = text.find(val, pos)
            if idx < 0:
                break
            spans.append((idx, idx + len(val), f"ML_{kind}" if not kind.startswith("ML_") else kind, val))
            pos = idx + len(val)
    return spans


def _ner_cache_key(scan_text: str, cfg: Dict[str, Any]) -> str:
    h = hashlib.sha256()
    h.update(str(cfg.get("local_model_mode") or "ner").encode("utf-8"))
    h.update(b"\x00")
    h.update(str(cfg.get("local_model_url") or "").encode("utf-8"))
    h.update(b"\x00")
    h.update(str(cfg.get("local_model_name") or "").encode("utf-8"))
    h.update(b"\x00")
    h.update(str(cfg.get("local_model_threshold", 0.8)).encode("utf-8"))
    h.update(b"\x00")
    h.update(scan_text.encode("utf-8", errors="replace"))
    return h.hexdigest()


def _ner_cache_get(data_dir: Path, key: str, scan_text: str) -> Optional[List[Tuple[int, int, str, str]]]:
    cache_path = data_dir / ".ner_cache.json"
    if not cache_path.is_file():
        return None
    try:
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
        entry = raw.get(key) if isinstance(raw, dict) else None
        if not isinstance(entry, dict):
            return None
        if time.time() - float(entry.get("ts", 0)) > NER_CACHE_TTL_S:
            return None
        spans: List[Tuple[int, int, str, str]] = []
        for s, e, kind in entry.get("spans") or []:
            if isinstance(s, int) and isinstance(e, int) and 0 <= s < e <= len(scan_text):
                spans.append((s, e, str(kind), scan_text[s:e]))
        return spans
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return None


def _ner_cache_put(data_dir: Path, key: str, spans: List[Tuple[int, int, str, str]]) -> None:
    """Store span offsets/kinds only (never raw plaintext) under a short-TTL hash cache."""
    cache_path = data_dir / ".ner_cache.json"
    lock_path = data_dir / ".ner_cache.lock"
    now = time.time()
    compact = [[s, e, kind] for s, e, kind, _ in spans]
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                raw: Dict[str, Any] = {}
                if cache_path.is_file():
                    try:
                        loaded = json.loads(cache_path.read_text(encoding="utf-8"))
                        if isinstance(loaded, dict):
                            raw = loaded
                    except (OSError, json.JSONDecodeError):
                        raw = {}
                # Drop expired entries
                raw = {
                    k: v
                    for k, v in raw.items()
                    if isinstance(v, dict) and now - float(v.get("ts", 0)) <= NER_CACHE_TTL_S
                }
                raw[key] = {"ts": now, "spans": compact}
                if len(raw) > NER_CACHE_MAX_ENTRIES:
                    oldest = sorted(raw.items(), key=lambda kv: float(kv[1].get("ts", 0)))
                    for k, _ in oldest[: len(raw) - NER_CACHE_MAX_ENTRIES]:
                        raw.pop(k, None)
                _atomic_write_json(cache_path, raw, mode=0o600)
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


def _detect_with_local_model(
    text: str,
    cfg: Dict[str, Any],
    data_dir: Optional[Path] = None,
) -> List[Tuple[int, int, str, str]]:
    if not cfg.get("local_model_enabled", False):
        return []
    max_chars = int(cfg.get("local_model_max_chars", 16000))
    scan_text = text[:max_chars]
    cache_key = _ner_cache_key(scan_text, cfg) if data_dir is not None else ""
    if data_dir is not None:
        cached = _ner_cache_get(data_dir, cache_key, scan_text)
        if cached is not None:
            return cached

    mode = str(cfg.get("local_model_mode") or "ner").lower()
    spans = _call_openai_endpoint(scan_text, cfg) if mode == "openai" else _call_ner_endpoint(scan_text, cfg)
    if spans is None:
        return []
    # Cache all successful responses (including empty `[]`), but never transient connection errors (`None`).
    if data_dir is not None:
        _ner_cache_put(data_dir, cache_key, spans)
    return spans


def check_local_model_health(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Probe the configured local model endpoint for dashboard status."""
    mode = str(cfg.get("local_model_mode") or "ner").lower()
    url = str(cfg.get("local_model_url") or "").strip()
    if not url:
        return {"ok": False, "status": "unconfigured", "mode": mode, "message": "Local model endpoint URL is not configured"}
    allow_remote = bool(cfg.get("local_model_allow_remote", False))
    t0 = time.time()
    try:
        if mode == "ner":
            health_url = re.sub(r"/detect/?$", "/health", url)
            req = urllib.request.Request(health_url, method="GET")
            with _urlopen_local(req, timeout=2.0, allow_remote=allow_remote) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            ms = int((time.time() - t0) * 1000)
            return {
                "ok": bool(data.get("ok", True)),
                "status": "connected",
                "mode": mode,
                "backend": data.get("backend", "ner"),
                "model": data.get("model", ""),
                "latencyMs": ms,
                "message": f"Connected · {data.get('backend', 'ner')} ({data.get('model', 'ready')}) · {ms}ms",
            }
        # OpenAI-compatible probe: GET /v1/models
        models_url = re.sub(r"/chat/completions/?$", "/models", url)
        req = urllib.request.Request(models_url, method="GET")
        with _urlopen_local(req, timeout=2.0, allow_remote=allow_remote) as resp:
            resp.read()
        ms = int((time.time() - t0) * 1000)
        return {
            "ok": True,
            "status": "connected",
            "mode": mode,
            "model": cfg.get("local_model_name", ""),
            "latencyMs": ms,
            "message": f"Connected to OpenAI-compatible endpoint · {ms}ms",
        }
    except Exception as exc:
        return {
            "ok": False,
            "status": "error",
            "mode": mode,
            "error": str(exc),
            "message": f"Disconnected ({exc})",
        }


def redact_text(
    text: str,
    vault: RedactVault,
    cfg: Optional[Dict[str, Any]] = None,
    *,
    file_path: str = "",
) -> RedactResult:
    """Detect secrets in text (rules + optional local model), store mappings, and return redacted text."""
    if not text:
        return RedactResult(text=text)
    config = cfg if cfg is not None else load_config(vault.data_dir)
    if not config.get("enabled", True):
        return RedactResult(text=text)

    allowlist = [str(x) for x in (config.get("allowlist", []) or []) if x]
    rules = _build_rules(config)
    is_config = _is_config_file(file_path)

    # Collect non-overlapping spans (deterministic rules take precedence over local model)
    spans: List[Tuple[int, int, str, str]] = []
    occupied: List[Tuple[int, int]] = []

    def _overlaps(s: int, e: int) -> bool:
        for os_, oe_ in occupied:
            if s < oe_ and e > os_:
                return True
        return False

    for rule in rules:
        for match in rule.pattern.finditer(text):
            try:
                start, end = match.span(rule.group)
                val = match.group(rule.group)
            except IndexError:
                continue
            if start < 0 or end <= start:
                continue
            quoted = bool(rule.kind == "ENV_SECRET" and match.group(1))
            has_assign_space = False
            next_char = text[end : end + 1]
            if rule.kind == "ENV_SECRET":
                prefix_part = text[match.start() : start]
                has_assign_space = bool(re.search(r"(?:\s[:=]|[:=]\s)", prefix_part))
            if _is_ignored_value(
                val,
                allowlist,
                kind=rule.kind,
                quoted=quoted,
                has_assign_space=has_assign_space,
                next_char=next_char,
                is_config=is_config,
            ):
                continue
            if _overlaps(start, end):
                continue
            spans.append((start, end, rule.kind, val))
            occupied.append((start, end))

    model_hits = 0
    for start, end, kind, val in _detect_with_local_model(text, config, data_dir=vault.data_dir):
        if _is_ignored_value(val, allowlist) or _overlaps(start, end):
            continue
        spans.append((start, end, kind, val))
        occupied.append((start, end))
        model_hits += 1

    if not spans:
        return RedactResult(text=text)

    ttl_days = int(config.get("vault_ttl_days", 30))
    max_entries = int(config.get("vault_max_entries", 2000))
    mapping = vault.store_many(
        ((kind, val) for _, _, kind, val in spans),
        ttl_days=ttl_days,
        max_entries=max_entries,
    )
    spans.sort(key=lambda item: item[0])

    parts: List[str] = []
    cursor = 0
    kinds_seen: List[str] = []
    placeholders_seen: List[str] = []
    for start, end, kind, val in spans:
        parts.append(text[cursor:start])
        ph = mapping[(kind, val)]
        parts.append(ph)
        cursor = end
        if kind not in kinds_seen:
            kinds_seen.append(kind)
        if ph not in placeholders_seen:
            placeholders_seen.append(ph)
    parts.append(text[cursor:])

    return RedactResult(
        text="".join(parts),
        count=len(spans),
        kinds=kinds_seen,
        placeholders=placeholders_seen,
        model_count=model_hits,
    )


def detect_secrets(text: str, cfg: Optional[Dict[str, Any]] = None) -> List[Tuple[str, str]]:
    """Detect secrets without writing to the vault (used for PreInvocation guard)."""
    if not text:
        return []
    config = cfg if cfg is not None else load_config()
    if not config.get("enabled", True):
        return []
    allowlist = [str(x) for x in (config.get("allowlist", []) or []) if x]
    rules = _build_rules(config)
    found: List[Tuple[str, str]] = []
    seen_vals = set()
    for rule in rules:
        for match in rule.pattern.finditer(text):
            try:
                start, end = match.span(rule.group)
                val = match.group(rule.group)
            except IndexError:
                continue
            quoted = bool(rule.kind == "ENV_SECRET" and match.group(1))
            has_assign_space = False
            next_char = text[end : end + 1]
            if rule.kind == "ENV_SECRET":
                prefix_part = text[match.start() : start]
                has_assign_space = bool(re.search(r"(?:\s[:=]|[:=]\s)", prefix_part))
            if (
                _is_ignored_value(
                    val,
                    allowlist,
                    kind=rule.kind,
                    quoted=quoted,
                    has_assign_space=has_assign_space,
                    next_char=next_char,
                )
                or val in seen_vals
            ):
                continue
            seen_vals.add(val)
            found.append((rule.kind, val))
    return found


_MANGLED_PLACEHOLDER_RE = re.compile(r"\{\{REDACTED:[^\s\"'`,;\])]{0,80}")


def restore_text(text: str, vault: RedactVault) -> RestoreResult:
    """Restore all known placeholders in text; report any unknown or mangled placeholders."""
    if not text or PLACEHOLDER_PREFIX not in text:
        return RestoreResult(text=text)

    mapping = vault.lookup_all()
    unknown: List[str] = []
    restored_phs: List[str] = []
    restored = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal restored
        ph = match.group(0)
        if ph in mapping:
            restored += 1
            if ph not in restored_phs:
                restored_phs.append(ph)
            return mapping[ph]
        if ph not in unknown:
            unknown.append(ph)
        return ph

    new_text = PLACEHOLDER_RE.sub(_replace, text)
    # Catch truncated/mangled placeholders that start with "{{REDACTED:" but don't match PLACEHOLDER_RE
    if PLACEHOLDER_PREFIX in new_text:
        for m in _MANGLED_PLACEHOLDER_RE.finditer(new_text):
            mangled = m.group(0)
            if mangled not in unknown:
                unknown.append(mangled)
    if restored_phs:
        vault.touch(restored_phs)
    return RestoreResult(
        text=new_text,
        restored_count=restored,
        placeholders=restored_phs,
        unknown_placeholders=unknown,
    )
