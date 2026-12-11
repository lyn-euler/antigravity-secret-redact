#!/usr/bin/env bash
# Optional one-command installer for the local ONNX NER daemon (GLiNER + ONNX Runtime).
# Installs into an isolated venv under ~/.gemini/antigravity/plugin_data/secret-redact/ner-venv
# so it never pollutes your global Python environment.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${SECRET_REDACT_DATA_DIR:-${PLUGIN_DATA:-$HOME/.gemini/antigravity/plugin_data/secret-redact}}"
VENV_DIR="$DATA_DIR/ner-venv"

echo "[secret-redact] Creating isolated venv at: $VENV_DIR"
mkdir -p "$DATA_DIR"
python3 -m venv "$VENV_DIR"

echo "[secret-redact] Installing onnxruntime and gliner..."
"$VENV_DIR/bin/pip" install --upgrade pip >/dev/null
"$VENV_DIR/bin/pip" install onnxruntime gliner

echo ""
echo "[secret-redact] Done! Start the local ONNX NER daemon with:"
echo "  \"$VENV_DIR/bin/python\" \"$SCRIPT_DIR/ner_daemon.py\" --port 18421"
echo ""
echo "Then open the Secret Redact panel -> Settings -> enable Local Model -> click Test Connection."
