# CYB331 Final Project — Secure Development Pipeline (Track B)

A non-agentic **scan → triage → report** pipeline for three vulnerability
classes — **SQL injection, XSS, and file upload** — against a **local** OWASP
Juice Shop instance, using **sqlmap** (SQL injection), **Playwright** (XSS, verified by real
browser JavaScript execution) and **fuxploider** (file upload).

> ⚠️ **Local target only.** Everything runs against your own Juice Shop
> container (`localhost:3000`). The assignment forbids scanning any shared or
> public instance, and `run_pipeline.py` refuses any non-local target.

This is the **midpoint pipeline** (pre-agent): run the scanners, collect and
triage findings, show a before/after when a fix is applied. The optional agentic
layer (Track A) can be added later on top of this same pipeline.

## Layout

```
target/     run_juiceshop.sh   start/stop the local Juice Shop container
scanners/   run_sqlmap.sh      SQLi scan (login email param)
            run_playwright.sh  XSS check (DOM XSS in search, verified in a browser)
            run_fuxploider.sh  file-upload scan
pipeline/   run_pipeline.py    orchestrates the scanners (local-only guard)
            triage.py          parse -> dedupe -> rank -> report
report/     (reserved for richer reporting)
fix/        sqli/ xss/ upload/ one defined fix per class (Dockerfile + diff)
            (patched images: docker rmi $(docker images -q 'cyb331/*') to clean up)
scripts/    lab_up.sh          one command: start target, scan, open report
            before_after.sh    stock scan -> apply fixes -> rescan -> summary
docs/       ARCHITECTURE.md, PIPELINE_WEDNESDAY.md
branch_plans/ one file per member (Nick, Alec, Liam, Aerin)
results/     (generated) raw tool output + findings.json + report.html
```

## Prerequisites (in the VM)

```bash
# Docker (to run Juice Shop)
docker --version
   # ensure it has permissions 
   sudo usermod -aG docker $USER
curl --version
python --version

# The three scanners
sqlmap --version
Playwright:
    cd ~/<project_folder>
    python3 -m venv .venv
    source .venv/bin/activate
    pip install playwright
    python -m playwright install --with-deps chromium
# fuxploider is run from a clone (requests must be < 2.33 or fuxploider crashes):
git clone https://github.com/almandin/fuxploider ~/security-tools/fuxploider
python3 -m venv ~/security-tools/fuxploider/.venv
~/security-tools/fuxploider/.venv/bin/pip install -r ~/security-tools/fuxploider/requirements.txt "requests<2.33"
# (run_fuxploider.sh finds it there; or export FUXPLOIDER=/path/to/fuxploider.py)
```

If any are missing, see each tool's install page. `run_pipeline.py` skips a
scanner that isn't installed (exit code 2) rather than failing the whole run.

## Check Playwright - Ensure Venv is being Utilized
```bash
source ~/Final_Project_Fresh_Pull/CYB331FinalProject/.venv/bin/activate
python3 -c "import playwright; print('venv OK', playwright.__file__)"
```

## Run it

```bash
./scripts/lab_up.sh
```

That starts Juice Shop, runs all three scanners against it, triages the output,
and opens `results/report.html` — a table of each vulnerability class, the tool
that found it, the CWE / OWASP mapping, severity, and detection status.

If `results/report.html` does not open, use xdg-open index.html

Run a single scanner while developing:
```bash
python3 pipeline/run_pipeline.py --only sqlmap
```

## Before/after (the rubric's key demo)

```bash
./scripts/before_after.sh          # stock run, then patched run, then a summary table
```

1. **Before:** the full pipeline runs against stock Juice Shop v20.5.0 and detects
   SQLi, XSS and file upload.
2. **Fix:** one defined fix per class, each a single-file change layered onto the same
   image (`fix/sqli`, `fix/xss`, `fix/upload`).
3. **After:** the same pipeline runs again and each finding clears. Manual checks
   (bypass login, real login, `.php` vs `.pdf` upload) show the fix blocks the attack
   and keeps normal use working.

`--fixes "xss upload"` applies only some fixes, which shows each fix clears only its
own finding. `--show` opens Juice Shop and the reports in the browser for a live demo.
Full writeup and captured output: [`docs/BEFORE_AFTER.md`](docs/BEFORE_AFTER.md).
For the SQLi deep dive, see [`docs/SQLI_BEFORE_AFTER.md`](docs/SQLI_BEFORE_AFTER.md).

## Deliverables (per the guidelines)

Presentation + live demo, source + setup instructions (this README), a 5-min
recorded demo, and a contribution report. Keep it small and *running* — a
simple pipeline that works end-to-end beats an ambitious one that doesn't.
