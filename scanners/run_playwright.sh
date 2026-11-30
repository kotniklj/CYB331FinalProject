#!/usr/bin/env bash
#
# run_playwright.sh — XSS check of local Juice Shop with Playwright.
#
# Wrapper so the pipeline can call the Playwright check like the other
# scanners (bash script + URL, exit 2 = tool not installed). The real work is
# in run_playwright.py: headless Chromium loads the search-bar DOM XSS payload
# and only reports a hit if the payload's own alert(marker) fires.
#
#   ./run_playwright.sh [base_url]     # default http://localhost:3000
#
set -euo pipefail

BASE="${1:-http://localhost:3000}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/results"
mkdir -p "$OUT"

python3 -c "import playwright" >/dev/null 2>&1 || {
    echo "ERROR: Playwright not installed (pip3 install playwright && python3 -m playwright install chromium)."
    exit 2
}

rm -f "$OUT/playwright.json"     # never let triage read a previous run's result
echo "[playwright] checking $BASE/#/search (q) for DOM XSS"
python3 -u "$ROOT/scanners/run_playwright.py" "$BASE" 2>&1 | tee "$OUT/playwright.txt"
echo "[playwright] raw output -> results/playwright.txt (+ playwright.json, playwright.png)"
