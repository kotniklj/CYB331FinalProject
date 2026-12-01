#!/usr/bin/env bash
#
# run_fuxploider.sh — file-upload scan of local Juice Shop with fuxploider.
#
# Juice Shop's complaint form (/#/complain) only lets you pick .pdf/.zip in the
# browser, but that check is client-side. The real endpoint, POST /file-upload
# (multipart field "file"), is an API with no HTML form, so fuxploider runs in
# manual-form mode (-m --input-name file --form-action /file-upload). A 204 with
# an empty body means the upload was accepted; an error page means rejected.
#
#   ./run_fuxploider.sh [upload_url]     # default http://localhost:3000/file-upload
#
# fuxploider is run from a clone. It is found via $FUXPLOIDER, then
# ~/security-tools/fuxploider/fuxploider.py, then `fuxploider` on PATH. If the
# clone has a .venv, its python is used. Note: fuxploider breaks on
# requests >= 2.33 ("a bytes-like object is required"), so install it with:
#   pip install -r requirements.txt "requests<2.33"
set -euo pipefail

UPLOAD_URL="${1:-http://localhost:3000/file-upload}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/results"
mkdir -p "$OUT"

FUX="${FUXPLOIDER:-}"
[ -n "$FUX" ] || { [ -f "$HOME/security-tools/fuxploider/fuxploider.py" ] && FUX="$HOME/security-tools/fuxploider/fuxploider.py"; } || true
[ -n "$FUX" ] || FUX="$(command -v fuxploider || true)"
if [ -z "$FUX" ] || [ ! -f "$FUX" ]; then
    echo "ERROR: fuxploider not found. git clone https://github.com/almandin/fuxploider"
    echo "       then set FUXPLOIDER=/path/to/fuxploider.py (see the comment at the top of this script)."
    exit 2
fi
FUX_DIR="$(cd "$(dirname "$FUX")" && pwd)"
PY="$FUX_DIR/.venv/bin/python3"; [ -x "$PY" ] || PY="python3"

# fuxploider's URL validator rejects "localhost", so use the loopback IP.
# (sed, not ${URL/\/\/localhost/...}: bash 3.2 on macOS keeps the backslashes in the
# replacement and fuxploider then gets "http:\/\/127.0.0.1...", crashing every request.)
URL="$(printf '%s' "$UPLOAD_URL" | sed 's#^\(https\{0,1\}://\)localhost#\1127.0.0.1#')"
ACTION="/$(printf '%s' "$URL" | sed 's#^[a-z]*://[^/]*/##')"

echo "[fuxploider] probing upload at $URL (field: file)"
# yes: answers fuxploider's "Start uploading payloads? [Y/n]" prompt.
# -n 30: recon with the 30 most common extensions; -T 4: four threads.
( cd "$FUX_DIR" && yes y | "$PY" -W ignore "$(basename "$FUX")" \
    -u "$URL" -m --input-name file --form-action "$ACTION" \
    --not-regex "Error|error|not allowed|blocked" -n 30 -T 4 ) \
    2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tee "$OUT/fuxploider.txt" || true

if grep -q "a bytes-like object is required" "$OUT/fuxploider.txt"; then
    echo "[fuxploider] ERROR: fuxploider crashed on every upload: its 'requests' library is too new."
    echo "            Fix: $PY -m pip install \"requests<2.33\"   then re-run."
    exit 1
fi
# Any other crash inside fuxploider's upload threads (bad URL, refused connection, ...)
# shows up as tracebacks with no "valid extension" lines. Treat that as a failed scan,
# not a clean one, or a broken run would look like "the fix cleared the finding".
if grep -q "^Traceback" "$OUT/fuxploider.txt" && ! grep -qi "seems valid\|successful" "$OUT/fuxploider.txt"; then
    echo "[fuxploider] ERROR: fuxploider crashed during the scan (see results/fuxploider.txt):"
    grep -m1 -E "^[A-Za-z_.]+(Error|Exception|Schema)[:]" "$OUT/fuxploider.txt" | sed 's/^/            /' || true
    exit 1
fi
echo "[fuxploider] raw output -> results/fuxploider.txt"
