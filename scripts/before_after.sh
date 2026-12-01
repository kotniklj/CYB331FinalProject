#!/usr/bin/env bash
#
# before_after.sh — CYB331 before/after remediation demo for ALL three classes.
#
#   BEFORE: stock Juice Shop v20.5.0
#           -> full pipeline (sqlmap + Playwright + fuxploider) -> triage
#           -> SQLi, XSS and File Upload all DETECTED
#   AFTER:  the same image with the defined fixes applied (one file each)
#           -> the exact same pipeline run -> each fixed finding clears
#
#   fix/sqli/    login.js       parameterized login query          (CWE-89)
#   fix/xss/     main.js        no bypassSecurityTrustHtml on ?q=   (CWE-79)
#   fix/upload/  fileUpload.js  server-side .pdf/.zip allowlist    (CWE-434)
#
# The fixes are stacked into one "after" image (stock -> +sqli -> +xss -> +upload).
# Pick a subset with --fixes to show that each fix clears only its own finding:
#
#   ./scripts/before_after.sh                      # before + after, all fixes (~5-8 min)
#   ./scripts/before_after.sh before               # just the vulnerable run
#   ./scripts/before_after.sh after                # just the patched run
#   ./scripts/before_after.sh --fixes "xss upload" # after = only these fixes applied
#   ./scripts/before_after.sh --show               # open Juice Shop + reports in the browser
#
# Each run also does a few manual checks (curl / the running code) so the
# slide can show the fix blocks the attack without breaking normal use.
#
# Output: results/before-after/{before,after}/ + results/before-after/SUMMARY.txt
# Local target only (localhost:3000). Run from a writable copy, not /mnt.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT=3000
BASE="http://localhost:${PORT}"
NAME="juice-shop"
STOCK_IMAGE="bkimminich/juice-shop:v20.5.0"   # pinned: the fixes are written against this version
OUT="$ROOT/results/before-after"
MODE="both"; SHOW=0; FIXES="sqli xss upload"
while [ $# -gt 0 ]; do
    case "$1" in
        --show) SHOW=1 ;;
        --fixes) shift; FIXES="${1:-}" ;;
        before|after|both) MODE="$1" ;;
        *) echo "usage: $0 [before|after|both] [--fixes \"sqli xss upload\"] [--show]"; exit 1 ;;
    esac
    shift
done
for f in $FIXES; do
    case "$f" in sqli|xss|upload) ;; *) echo "ERROR: unknown fix '$f' (choose from: sqli xss upload)"; exit 1;; esac
done
[ -n "$FIXES" ] || { echo "ERROR: --fixes needs at least one of: sqli xss upload"; exit 1; }

case "$ROOT" in /mnt/*) echo "ERROR: $ROOT is the read-only share. Copy the repo to your home first."; exit 1;; esac

DOCKER="docker"; docker ps >/dev/null 2>&1 || DOCKER="sudo docker"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

open_url() { command -v xdg-open >/dev/null && xdg-open "$1" >/dev/null 2>&1 & }
banner() { printf '\n%s\n  %s\n%s\n' "============================================================" "$1" "============================================================"; }

start_target() {   # $1 = image
    $DOCKER rm -f "$NAME" >/dev/null 2>&1 || true
    $DOCKER run -d --name "$NAME" -p "127.0.0.1:${PORT}:3000" "$1" >/dev/null
    echo -n "Waiting for Juice Shop ($1)"
    for _ in $(seq 1 180); do
        curl -s -o /dev/null "$BASE/rest/admin/application-version" && { echo " — up"; return 0; }
        echo -n "."; sleep 1
    done
    echo; echo "ERROR: Juice Shop never came up. Check: $DOCKER logs $NAME"; exit 1
}

login() {   # $1 = email, $2 = password -> "HTTP <code> -> <who / error>"
    local body code resp
    body=$(python3 -c 'import json,sys; print(json.dumps({"email":sys.argv[1],"password":sys.argv[2]}))' "$1" "$2")
    code=$(curl -s -o "$TMP/login" -w '%{http_code}' -H 'Content-Type: application/json' -d "$body" "$BASE/rest/user/login")
    resp=$(cat "$TMP/login")
    if echo "$resp" | grep -q '"token"'; then
        echo "HTTP $code -> logged in as $(echo "$resp" | grep -o '"umail":"[^"]*"' | head -1 | cut -d'"' -f4)"
    else
        echo "HTTP $code -> ${resp:0:70}"
    fi
}

upload() {   # $1 = filename -> "HTTP <code> -> accepted / <error>"
    printf '%%PDF-1.4 cyb331 test\n' > "$TMP/payload"
    local code resp
    code=$(curl -s -o "$TMP/upload" -w '%{http_code}' -F "file=@$TMP/payload;filename=$1" "$BASE/file-upload")
    resp=$(tr -d '\n' < "$TMP/upload" | sed 's/<[^>]*>/ /g; s/  */ /g')
    if [ "$code" = 204 ]; then echo "HTTP $code -> accepted"; else echo "HTTP $code -> ${resp:0:70}"; fi
}

manual_checks() {   # evidence that does not depend on the scanners
    $DOCKER cp "$NAME:/juice-shop/build/routes/login.js"      "$TMP/login.js"      >/dev/null
    $DOCKER cp "$NAME:/juice-shop/build/routes/fileUpload.js" "$TMP/fileUpload.js" >/dev/null
    $DOCKER cp "$NAME:/juice-shop/frontend/dist/frontend/main.js" "$TMP/main.js"   >/dev/null
    echo "[SQLi]   login query in the running container:"
    grep -o "sequelize.query('[^']*'\|sequelize.query(\`[^\`]*\`" "$TMP/login.js" | head -1 | cut -c1-110 | sed 's/^/           /'
    echo "         ' OR 1=1--  login : $(login "' OR 1=1--" "anything")"
    echo "         real login (jim)  : $(login "jim@juice-sh.op" "ncc-1701")"
    echo "[XSS]    search term assignment in the running main.js:"
    grep -o 'this\.searchValue=[^,]*' "$TMP/main.js" | grep -v 'void 0' | head -1 | sed 's/^/           /'
    echo "[Upload] server-side type check in the running fileUpload.js:"
    if grep -q "permittedFileTypes" "$TMP/fileUpload.js"; then
        echo "           checkFileType() rejects anything but .pdf/.zip"
    else
        echo "           checkFileType() only records the challenge, then calls next()"
    fi
    echo "         upload shell.php  : $(upload shell.php)"
    echo "         upload page.html  : $(upload page.html)"
    echo "         upload claim.pdf  : $(upload claim.pdf)"
}

run_phase() {   # $1 = before|after, $2 = image
    local phase="$1" image="$2" dir="$OUT/$1"
    rm -rf "$dir"; mkdir -p "$dir"
    banner "$(echo "$phase" | tr a-z A-Z): $image"
    start_target "$image"
    manual_checks | tee "$dir/manual_checks.txt"

    if [ "$SHOW" = 1 ]; then
        open_url "$BASE/#/search?q=%3Ciframe%20src%3D%22javascript:alert(%60xss%60)%22%3E"
        echo
        echo ">>> Juice Shop ($phase) is open with the XSS payload in the search box."
        echo ">>> $( [ "$phase" = before ] && echo 'You should see an alert pop up.' || echo 'No alert this time: the iframe is stripped.')"
        echo ">>> Also try  ' OR 1=1--  on $BASE/#/login"
        [ -t 0 ] && read -r -p ">>> Press Enter to run the pipeline... " _ || true
    fi

    # The real pipeline, all three scanners, exactly as ./scripts/lab_up.sh runs it.
    rm -rf "$ROOT/results/sqlmap" "$ROOT/results/logs"
    rm -f "$ROOT/results/"{sqlmap,playwright,fuxploider}.txt "$ROOT/results/"{playwright.json,playwright.png,findings.json,report.html}
    python3 -u "$ROOT/pipeline/run_pipeline.py" --base "$BASE" | tee "$dir/pipeline_console.txt"

    for f in sqlmap.txt playwright.txt playwright.json playwright.png fuxploider.txt findings.json report.html; do
        [ -f "$ROOT/results/$f" ] && cp "$ROOT/results/$f" "$dir/$f"
    done
}

class_status() {   # $1 = phase dir, $2 = class -> DETECTED (<confidence>) / not detected / FAILED / NOT RUN
    python3 - "$1" "$2" <<'PY'
import json, re, sys
from pathlib import Path
d, cls = Path(sys.argv[1]), sys.argv[2]
data = json.loads((d / "findings.json").read_text())
# The pipeline's scanner summary says whether each scanner exited cleanly. A failed
# scanner must never count as "cleared", whatever its leftover output parses to.
scanner = {"sqli": "sqlmap", "xss": "playwright", "file_upload": "fuxploider"}[cls]
console = (d / "pipeline_console.txt").read_text(errors="ignore") if (d / "pipeline_console.txt").exists() else ""
m = re.search(rf"^\s+{scanner}\s+(\S+)", console, re.M)
if m and m.group(1) not in ("OK",):
    print(f"{m.group(1)} (scanner)")
    sys.exit()
tool = {"sqli": "sqlmap.txt", "xss": "playwright.txt", "file_upload": "fuxploider.txt"}[cls]
hit = [f for f in data.get("findings", []) if f.get("class") == cls]
ran = next((t for t in data.get("tools", []) if t.get("file") == tool), {})
if hit:
    print(f"DETECTED ({hit[0].get('confidence', '?')})")
elif ran.get("status") in ("not run", "empty output"):
    print(f"NOT RUN ({ran['status']})")   # never report a scanner that didn't run as "cleared"
else:
    print("not detected")
PY
}

summary() {
    local s="$OUT/SUMMARY.txt"
    {
        echo "CYB331 — before/after remediation (stock Juice Shop v20.5.0 vs defined fixes)"
        echo "Generated: $(date '+%Y-%m-%d %H:%M %Z')"
        [ -f "$OUT/after/IMAGE" ] && echo "After image: $(cat "$OUT/after/IMAGE")"
        echo
        printf '%-16s %-10s %-11s %-24s %-24s\n' "CLASS" "CWE" "TOOL" "BEFORE" "AFTER"
        local row
        for row in "sqli SQL-Injection CWE-89 sqlmap" "xss XSS CWE-79 Playwright" "file_upload File-Upload CWE-434 fuxploider"; do
            set -- $row
            local b="-" a="-"
            [ -f "$OUT/before/findings.json" ] && b=$(class_status "$OUT/before" "$1")
            [ -f "$OUT/after/findings.json" ]  && a=$(class_status "$OUT/after" "$1")
            printf '%-16s %-10s %-11s %-24s %-24s\n' "${2//-/ }" "$3" "$4" "$b" "$a"
        done
        for p in before after; do
            [ -f "$OUT/$p/manual_checks.txt" ] || continue
            echo; echo "--- manual checks ($p) ---"
            cat "$OUT/$p/manual_checks.txt"
        done
    } | tee "$s"
}

build_after_image() {   # stacks the chosen fixes onto the stock image, prints the final tag
    local base="$STOCK_IMAGE" tag=""
    for f in sqli xss upload; do
        case " $FIXES " in *" $f "*) ;; *) continue;; esac
        tag="cyb331/juice-shop-fixed:${tag:+${tag#*:}-}$f"
        echo "  + fix/$f  ->  $tag" >&2
        $DOCKER build -q -t "$tag" --build-arg JUICE_SHOP_IMAGE="$base" "$ROOT/fix/$f" >/dev/null
        base="$tag"
    done
    echo "$base"
}

if [ "$MODE" != after ]; then
    run_phase before "$STOCK_IMAGE"
fi
if [ "$MODE" != before ]; then
    banner "Building patched image (fixes: $FIXES)"
    AFTER_IMAGE=$(build_after_image)
    run_phase after "$AFTER_IMAGE"
    echo "$AFTER_IMAGE (fixes: $FIXES)" > "$OUT/after/IMAGE"
fi

[ "$SHOW" = 1 ] || $DOCKER rm -f "$NAME" >/dev/null 2>&1 || true
banner "Result"
summary
echo
echo "Reports: $OUT/before/report.html  vs  $OUT/after/report.html"
if [ "$SHOW" = 1 ]; then
    for p in before after; do [ -f "$OUT/$p/report.html" ] && open_url "$OUT/$p/report.html"; done
    echo "Juice Shop is still running at $BASE. Stop it with:  $DOCKER rm -f $NAME"
fi
