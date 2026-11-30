#!/usr/bin/env bash

set -euo pipefail

UPLOAD_URL="${1:-http://localhost:3000/file-upload}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/results"
mkdir -p "$OUT"

FUX="${FUXPLOIDER:-$HOME/security-tools/fuxploider/fuxploider.py}"

if [ ! -f "$FUX" ]; then
    echo "ERROR: fuxploider not found at $FUX"
    exit 2
fi

FUX_DIR="$(dirname "$FUX")"
PYTHON="$FUX_DIR/.venv/bin/python3"

if [ ! -x "$PYTHON" ]; then
    echo "ERROR: Fuxploider Python environment not found"
    exit 2
fi

echo "[fuxploider] checking scanner installation"

(
    cd "$FUX_DIR"
    "$PYTHON" "$(basename "$FUX")" --help
) 2>&1 | tee "$OUT/fuxploider.txt"

echo "[fuxploider] installation check completed"