#!/usr/bin/env python3
"""Optional local ONNX NER daemon for secret-redact plugin.

Binds strictly to 127.0.0.1 and exposes:
  GET  /health  -> {"ok": true, "backend": "...", "model": "...", "ready": true}
  POST /detect  -> {"spans": [{"start": 0, "end": 6, "text": "...", "kind": "PERSON", "score": 0.94}], "elapsed_ms": 14}

Backends:
  - gliner-onnx: Multilingual PII NER via GLiNER + ONNX Runtime (CoreML on Apple Silicon / CPU elsewhere)
  - heuristic:   Zero-dependency fallback for quick testing without installing ONNX packages
  - auto:        Uses gliner-onnx if installed, otherwise falls back to heuristic
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Tuple

DEFAULT_MODEL = "urchade/gliner_multi_pii-v1"
DEFAULT_LABELS = [
    "person",
    "organization",
    "address",
    "phone number",
    "email",
    "credit card number",
    "id number",
    "bank account",
    "password",
]

LABEL_TO_KIND = {
    "person": "PERSON",
    "organization": "ORG",
    "address": "ADDRESS",
    "phone number": "PHONE",
    "email": "EMAIL",
    "credit card number": "CREDIT_CARD",
    "id number": "ID_NUMBER",
    "bank account": "BANK_ACCOUNT",
    "password": "PASSWORD",
}


class HeuristicDetector:
    """Zero-dependency fallback detector (useful for testing or offline sanity checks)."""

    name = "heuristic"

    def __init__(self) -> None:
        self.model_name = "builtin-heuristic"
        self._patterns: List[Tuple[str, re.Pattern[str], int, float]] = [
            # Chinese Resident ID (18 digits)
            ("ID_NUMBER", re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"), 0, 0.95),
            # Credit/bank card (16-19 digits, optionally grouped by space/hyphen)
            ("CREDIT_CARD", re.compile(r"(?<!\d)(?:\d{4}[- ]?){3}\d{4,7}(?!\d)"), 0, 0.88),
            # Explicit Chinese/English person name label
            ("PERSON", re.compile(r"(?:姓名|联系人|收件人|员工|客户|负责人|Name|Owner)\s*[:：=]\s*([\u4e00-\u9fa5]{2,4}|[A-Z][a-z]+ [A-Z][a-z]+)"), 1, 0.90),
            # Explicit Chinese address label
            ("ADDRESS", re.compile(r"(?:地址|住址|收货地址|Address)\s*[:：=]\s*([^\n,;，；]{6,48})"), 1, 0.88),
        ]

    def detect(self, text: str, threshold: float = 0.8, labels: List[str] | None = None) -> List[Dict[str, Any]]:
        spans: List[Dict[str, Any]] = []
        for kind, pat, grp, score in self._patterns:
            if score < threshold:
                continue
            for m in pat.finditer(text):
                s, e = m.span(grp)
                if s >= 0 and e > s:
                    spans.append(
                        {
                            "start": s,
                            "end": e,
                            "text": text[s:e],
                            "kind": kind,
                            "score": score,
                        }
                    )
        return spans


class GlinerOnnxDetector:
    """Multilingual PII NER powered by GLiNER + ONNX Runtime (CoreML / CPU)."""

    def __init__(self, model_name: str = DEFAULT_MODEL) -> None:
        import onnxruntime as ort  # type: ignore
        from gliner import GLiNER  # type: ignore

        providers = ort.get_available_providers()
        if "CoreMLExecutionProvider" in providers:
            self.provider_label = "CoreML"
        elif "CUDAExecutionProvider" in providers:
            self.provider_label = "CUDA"
        else:
            self.provider_label = "CPU"

        self.name = f"gliner-onnx ({self.provider_label})"
        self.model_name = model_name
        sys.stderr.write(f"[ner-daemon] Loading {model_name} via ONNX ({self.provider_label})...\n")
        sys.stderr.flush()
        try:
            self._model = GLiNER.from_pretrained(model_name, load_onnx_model=True)
        except Exception:
            # Fallback to standard PyTorch/default weights if the repo lacks a pre-exported ONNX file.
            self._model = GLiNER.from_pretrained(model_name)
            self.name = "gliner (torch)"
        sys.stderr.write(f"[ner-daemon] Model ready: {self.name}\n")
        sys.stderr.flush()

    def detect(self, text: str, threshold: float = 0.8, labels: List[str] | None = None) -> List[Dict[str, Any]]:
        use_labels = labels or DEFAULT_LABELS
        # Chunk long inputs to stay within transformer token limits (~384-512 tokens)
        chunk_size = 1200
        overlap = 120
        spans: List[Dict[str, Any]] = []
        seen = set()

        offset = 0
        n = len(text)
        while offset < n:
            chunk = text[offset : offset + chunk_size]
            entities = self._model.predict_entities(chunk, use_labels, threshold=threshold)
            for ent in entities:
                s = offset + int(ent["start"])
                e = offset + int(ent["end"])
                if (s, e) in seen or s < 0 or e <= s or e > n:
                    continue
                seen.add((s, e))
                lbl = str(ent.get("label", "pii")).lower()
                kind = LABEL_TO_KIND.get(lbl, re.sub(r"[^A-Z0-9_]", "_", lbl.upper()))
                spans.append(
                    {
                        "start": s,
                        "end": e,
                        "text": text[s:e],
                        "kind": kind,
                        "score": round(float(ent.get("score", threshold)), 4),
                    }
                )
            if offset + chunk_size >= n:
                break
            offset += chunk_size - overlap
        return spans


def create_detector(backend: str, model_name: str):
    if backend == "heuristic":
        return HeuristicDetector()
    if backend == "gliner-onnx":
        return GlinerOnnxDetector(model_name)
    # auto
    try:
        return GlinerOnnxDetector(model_name)
    except Exception as exc:
        sys.stderr.write(
            f"[ner-daemon] gliner/onnxruntime unavailable ({exc}); falling back to heuristic backend.\n"
            f"[ner-daemon] Run ./scripts/setup_ner_daemon.sh to install ONNX NER dependencies.\n"
        )
        sys.stderr.flush()
        return HeuristicDetector()


def make_handler(detector: Any):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep stdout/stderr quiet unless errors occur
            return

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if self.path.rstrip("/") == "/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "ready": True,
                        "backend": detector.name,
                        "model": detector.model_name,
                    },
                )
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path.rstrip("/") != "/detect":
                self._send_json(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(min(length, 2 * 1024 * 1024))
                req = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"error": f"invalid json: {exc}"})
                return

            text = req.get("text")
            if not isinstance(text, str) or not text:
                self._send_json(200, {"spans": [], "elapsed_ms": 0})
                return

            threshold = float(req.get("threshold", 0.8))
            labels = req.get("labels") if isinstance(req.get("labels"), list) else None
            t0 = time.time()
            spans = detector.detect(text, threshold=threshold, labels=labels)
            elapsed_ms = int((time.time() - t0) * 1000)
            self._send_json(200, {"spans": spans, "elapsed_ms": elapsed_ms, "backend": detector.name})

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Local ONNX NER daemon for secret-redact")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=18421, help="Bind port (default: 18421)")
    parser.add_argument(
        "--backend",
        choices=["auto", "gliner-onnx", "heuristic"],
        default="auto",
        help="Detection backend (default: auto)",
    )
    parser.add_argument("--model", default=DEFAULT_MODEL, help=f"GLiNER model ID (default: {DEFAULT_MODEL})")
    args = parser.parse_args()

    detector = create_detector(args.backend, args.model)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(detector))
    sys.stderr.write(
        f"[ner-daemon] Listening on http://{args.host}:{args.port} "
        f"(backend={detector.name}, model={detector.model_name})\n"
    )
    sys.stderr.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
