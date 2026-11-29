#!/usr/bin/env bash
#
# sqli_before_after.sh — CYB331 before/after remediation demo for SQL injection.
#
#   BEFORE: stock Juice Shop (login query built by string concatenation)
#           -> sqlmap via the pipeline -> SQL Injection DETECTED
#   AFTER:  same image with ONE file patched (parameterized login query)
#           -> the exact same sqlmap scan -> no SQLi finding
#
# Both runs use the same port, the same scanner script and the same triage, so
# the only thing that changes between them is the fix. Each run also sends one
# manual `' OR 1=1--` login and one real login, so you can show that the fix
# blocks the bypass without breaking normal logins.
#
#   ./scripts/sqli_before_after.sh            # both runs (~3-5 min)
#   ./scripts/sqli_before_after.sh before     # just the vulnerable run
#   ./scripts/sqli_before_after.sh after      # just the patched run
#
# Output: results/sqli-demo/{before,after}/ + results/sqli-demo/SUMMARY.txt
# Local target only (localhost:3000). Run from a writable copy, not /mnt.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT=3000
BASE="http://localhost:${PORT}"
NAME="juice-shop"
STOCK_IMAGE="bkimminich/juice-shop:v20.5.0"   # pinned: must match fix/sqli/login.*.js
PATCHED_IMAGE="cyb331/juice-shop-sqli-fixed"
OUT="$ROOT/results/sqli-demo"
MODE="${1:-both}"

case "$ROOT" in /mnt/*) echo "ERROR: $ROOT is the read-only share. Copy the repo to your home first."; exit 1;; esac

DOCKER="docker"; docker ps >/dev/null 2>&1 || DOCKER="sudo docker"
command -v sqlmap >/dev/null || { echo "ERROR: sqlmap not installed (sudo apt install -y sqlmap)."; exit 1; }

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

login() {   # $1 = email, $2 = password -> prints "HTTP <code> <short body>"
    local body code
    body=$(python3 -c 'import json,sys; print(json.dumps({"email":sys.argv[1],"password":sys.argv[2]}))' "$1" "$2")
    code=$(curl -s -o /tmp/cyb331_login.$$ -w '%{http_code}' -H 'Content-Type: application/json' \
                -d "$body" "$BASE/rest/user/login")
    local resp; resp=$(cat /tmp/cyb331_login.$$); rm -f /tmp/cyb331_login.$$
    if echo "$resp" | grep -q '"token"'; then
        local who; who=$(echo "$resp" | grep -o '"umail":"[^"]*"' | head -1)
        echo "HTTP $code  -> logged in ${who:-(token issued)}"
    else
        echo "HTTP $code  -> ${resp:0:80}"
    fi
}

run_phase() {   # $1 = before|after, $2 = image
    local phase="$1" image="$2" dir="$OUT/$1"
    rm -rf "$dir"; mkdir -p "$dir"
    banner "$(echo "$phase" | tr a-z A-Z): $image"
    start_target "$image"

    {
        echo "Phase:  $phase"
        echo "Image:  $image"
        echo "Login query in the running container:"
        # The image is distroless (no shell/grep inside), so copy the file out to read it.
        $DOCKER cp "$NAME:/juice-shop/build/routes/login.js" "$dir/login.js.running" >/dev/null
        grep -n 'sequelize.query(' "$dir/login.js.running" | sed 's/^ */    /' | cut -c1-200
        echo
        echo "Manual check 1: SQLi auth bypass, email = ' OR 1=1--"
        echo "    $(login "' OR 1=1--" "anything")"
        echo "Manual check 2: legitimate login (demo user jim@juice-sh.op)"
        echo "    $(login "jim@juice-sh.op" "ncc-1701")"
    } | tee "$dir/manual_checks.txt"

    # The real pipeline, exactly as the team runs it: sqlmap -> triage.
    rm -rf "$ROOT/results/sqlmap" "$ROOT/results/sqlmap.txt" "$ROOT/results/findings.json" "$ROOT/results/report.html"
    python3 "$ROOT/pipeline/run_pipeline.py" --base "$BASE" --only sqlmap | tee "$dir/pipeline_console.txt"

    cp "$ROOT/results/sqlmap.txt"     "$dir/sqlmap.txt"
    cp "$ROOT/results/findings.json"  "$dir/findings.json"
    cp "$ROOT/results/report.html"    "$dir/report.html"
}

sqli_status() {   # $1 = findings.json -> DETECTED / not detected
    python3 - "$1" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
rows = data if isinstance(data, list) else data.get("findings", [])
hit = [r for r in rows if "sql" in str(r.get("vuln", r.get("class", ""))).lower()
       and (r.get("detected") or r.get("status") in ("detected", "confirmed", "likely"))]
print("DETECTED" if hit else "not detected")
PY
}

summary() {
    local s="$OUT/SUMMARY.txt"
    {
        echo "CYB331 — SQL injection before/after (sqlmap, /rest/user/login email)"
        echo "Generated: $(date '+%Y-%m-%d %H:%M %Z')   sqlmap $(sqlmap --version 2>/dev/null | tail -1)"
        echo
        printf '%-8s %-14s %-44s %s\n' "RUN" "SQLi FINDING" "' OR 1=1-- LOGIN" "REAL LOGIN"
        for p in before after; do
            [ -f "$OUT/$p/findings.json" ] || continue
            local bypass real
            bypass=$(sed -n '/Manual check 1/{n;p}' "$OUT/$p/manual_checks.txt" | sed 's/^ *//' | cut -c1-44)
            real=$(sed -n '/Manual check 2/{n;p}' "$OUT/$p/manual_checks.txt" | sed 's/^ *//')
            printf '%-8s %-14s %-44s %s\n' "$p" "$(sqli_status "$OUT/$p/findings.json")" "$bypass" "$real"
        done
        echo
        for p in before after; do
            [ -f "$OUT/$p/sqlmap.txt" ] || continue
            echo "--- sqlmap verdict ($p) ---"
            grep -E "identified the following injection point|is vulnerable|does not seem to be injectable|do not appear to be injectable|back-end DBMS" \
                "$OUT/$p/sqlmap.txt" | sed 's/^/  /' | sort -u | head -8
        done
    } | tee "$s"
}

case "$MODE" in
    before|both) run_phase before "$STOCK_IMAGE" ;;&
    after|both)
        banner "Building patched image ($PATCHED_IMAGE)"
        $DOCKER build -q -t "$PATCHED_IMAGE" --build-arg JUICE_SHOP_IMAGE="$STOCK_IMAGE" "$ROOT/fix/sqli" >/dev/null
        run_phase after "$PATCHED_IMAGE" ;;
    *) echo "usage: $0 [before|after|both]"; exit 1 ;;
esac

$DOCKER rm -f "$NAME" >/dev/null 2>&1 || true
banner "Result"
summary
echo
echo "Reports: $OUT/before/report.html  vs  $OUT/after/report.html"
