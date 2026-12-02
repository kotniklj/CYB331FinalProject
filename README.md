# CYB331 Final Project — Secure Development Pipeline (Track B)

A **scan → triage → report** pipeline that finds three vulnerability classes in a
**local** OWASP Juice Shop instance:

| Class | Tool | Where | CWE |
|---|---|---|---|
| SQL injection | **sqlmap** | `POST /rest/user/login` (`email`) | CWE-89 |
| Cross-site scripting (DOM XSS) | **Playwright** (headless Chromium, confirms the payload's `alert()` really runs) | `/#/search?q=` | CWE-79 |
| Unrestricted file upload | **fuxploider** | `POST /file-upload` (`file`) | CWE-434 |

One command starts Juice Shop, runs all three scanners, merges and ranks the
findings, and opens an HTML report. A working run ends with **3/3 classes detected**.

> ⚠️ **Local target only.** Everything runs against your own Juice Shop container on
> `localhost:3000`. The assignment forbids scanning shared or public instances, and
> `run_pipeline.py` refuses any non-local target.

---

## 1. Setup (once per machine)

Tested on an Ubuntu VM (ARM64, Python 3.14). Any recent Ubuntu or Debian should work.
You need internet access for the installs and the first Juice Shop image download.

### 1.1 Docker

```bash
sudo apt update
sudo apt install -y docker.io git curl python3-venv python3-pip
sudo usermod -aG docker $USER      # lets you run docker without sudo
```
**Log out and back in** (or reboot) so the docker group applies. Check with
`docker ps`; it should print an empty table, not "permission denied".
(If you skip this, the scripts fall back to `sudo docker` and asks for your password.)

### 1.2 Get the code

Clone into your **home folder**. Don't run it from a read-only shared folder such as
`/mnt/...`, because the pipeline writes its results inside the project.

```bash
git clone -b Final https://github.com/kotniklj/CYB331FinalProject.git ~/CYB331FinalProject
cd ~/CYB331FinalProject
```
The **`Final`** branch is the submitted version. (If you already cloned, run `git checkout Final && git pull`.)

### 1.3 Playwright (XSS check) — into the project's own `.venv`

Ubuntu blocks system-wide `pip install`, so Playwright goes into a virtual environment
inside the project:

```bash
cd ~/CYB331FinalProject
python3 -m venv .venv
source .venv/bin/activate
pip install playwright
python -m playwright install --with-deps chromium     # asks for sudo once
```
Check that the venv has it:
```bash
python3 -c "import playwright; print('venv OK', playwright.__file__)"
```
The scripts use `.venv` automatically, so Playwright still works in a new terminal
(including the windows `lab_up.sh` opens) even when the venv isn't activated there.

### 1.4 sqlmap (SQL injection)

```bash
sudo apt install -y sqlmap
```

### 1.5 fuxploider (file upload) — with `requests<2.33`

fuxploider is run from a clone in `~/security-tools/fuxploider`, where the scripts
look for it. **It crashes with requests 2.33 or newer** ("a bytes-like object is
required"), so pin it:

```bash
mkdir -p ~/security-tools
git clone https://github.com/almandin/fuxploider.git ~/security-tools/fuxploider
python3 -m venv ~/security-tools/fuxploider/.venv
~/security-tools/fuxploider/.venv/bin/pip install -r ~/security-tools/fuxploider/requirements.txt "requests<2.33"
```
(If you keep fuxploider somewhere else, `export FUXPLOIDER=/path/to/fuxploider.py`.)

### 1.6 Check everything

```bash
cd ~/CYB331FinalProject
docker ps >/dev/null && echo "docker OK"
sqlmap --version | head -1
.venv/bin/python3 -c "import playwright; print('playwright OK')"
~/security-tools/fuxploider/.venv/bin/python3 -c "import requests; print('requests', requests.__version__)"   # must be < 2.33
```

---

## 2. Run the pipeline

```bash
cd ~/CYB331FinalProject
./scripts/lab_up.sh
```

On a desktop this opens two terminal windows:

* **1-JuiceShop** starts the container (the first run downloads the image, about 1 to 2 min)
  and then shows its log. While sqlmap runs you'll see lots of `SQLITE_ERROR` stack
  traces there. **That's normal.** They're sqlmap's injection payloads hitting the
  database.
* **2-Pipeline** waits for Juice Shop, runs sqlmap → Playwright → fuxploider, triages,
  and opens the report. A full run takes about **4 to 6 minutes**, mostly sqlmap.

Juice Shop itself also opens in the browser at <http://localhost:3000>.

**Expected result:**

```
F1  High    SQL Injection             /rest/user/login (email)  sqlmap      confirmed
F2  High    Unrestricted File Upload  /file-upload (file)       fuxploider  likely
F3  Medium  Cross-Site Scripting      /#/search (q)             Playwright  confirmed
... 3/3 classes detected
```

**Output** (rewritten on every run):

| File | What it is |
|---|---|
| `results/report.html` | The report: one row per finding with tool, CWE/OWASP, severity, confidence. If it doesn't open on its own: `xdg-open results/report.html` |
| `results/findings.json` | The same findings as JSON |
| `results/sqlmap.txt`, `playwright.txt`, `fuxploider.txt` | Raw output from each tool |
| `results/playwright.png` | Screenshot of the XSS firing |
| `results/logs/<tool>.log` | Full console log of each scanner |

**Stop Juice Shop** when you're done:
```bash
./scripts/lab_up.sh --stop
```

### Useful variations

```bash
./scripts/lab_up.sh --only sqlmap                       # one scanner: sqlmap | playwright | fuxploider
python3 pipeline/run_pipeline.py --only playwright      # same, without the launcher (Juice Shop must be running)
python3 pipeline/run_pipeline.py --triage-only          # rebuild the report from existing results/
python3 pipeline/run_pipeline.py --dry-run              # show what would run
```

---

## 3. Before/after demo (all three fixes)

This is the rubric's key demo. One command runs the **same** pipeline twice:

1. **Before:** stock Juice Shop v20.5.0. SQLi, XSS and file upload are all **DETECTED**.
2. **Fix:** builds a patched image with one defined, single-file fix per class:

   | Fix | File changed | What it does |
   |---|---|---|
   | `fix/sqli/` | `routes/login.js` | Parameterized login query instead of string concatenation (CWE-89) |
   | `fix/xss/` | `frontend main.js` | Removes `bypassSecurityTrustHtml` on the search term, so Angular sanitizes it (CWE-79) |
   | `fix/upload/` | `routes/fileUpload.js` | Server-side allowlist: only `.pdf` and `.zip` are accepted (CWE-434) |

3. **After:** the same scan against the patched image. All three findings clear (**0/3**).

```bash
cd ~/CYB331FinalProject
./scripts/before_after.sh
```
It takes about **5 to 8 minutes**. It needs the same setup as section 1, nothing extra.
At the end it prints a summary table:

```
CLASS          CWE      TOOL        BEFORE                AFTER
SQL Injection  CWE-89   sqlmap      DETECTED (confirmed)  not detected
XSS            CWE-79   Playwright  DETECTED (confirmed)  not detected
File Upload    CWE-434  fuxploider  DETECTED (likely)     not detected
```
followed by manual checks for both phases. Before the fix, `' OR 1=1--` logs in as admin and
`shell.php` uploads. After it, the bypass gets **401** while a normal login still works, and
`.php`/`.html` uploads get **400** while `.pdf` still uploads.

**For a live demo**, add `--show`:
```bash
./scripts/before_after.sh --show
```
For each phase it opens Juice Shop in the browser with the XSS payload already in the search
box. The **before** phase pops an alert and the **after** phase doesn't. It then pauses so you
can try `' OR 1=1--` at <http://localhost:3000/#/login> yourself. **Press Enter** to run the
scan. At the end both reports open, and the patched Juice Shop is left running. Stop it with
`./scripts/lab_up.sh --stop`.

Other options:
```bash
./scripts/before_after.sh before               # only the vulnerable run
./scripts/before_after.sh after                # only the patched run
./scripts/before_after.sh --fixes "xss upload" # apply only some fixes: shows each fix clears only its own finding
./scripts/sqli_before_after.sh --show          # older SQLi-only version of the demo
```

**Output:** `results/before-after/SUMMARY.txt`, plus `before/` and `after/` folders that each
hold `report.html`, `findings.json` and the raw tool output.
Write-up and a captured run: [docs/BEFORE_AFTER.md](docs/BEFORE_AFTER.md) and
`docs/before-after-demo/`. SQLi deep dive: [docs/SQLI_BEFORE_AFTER.md](docs/SQLI_BEFORE_AFTER.md).

> In the **after** run, fuxploider still logs many "Upload of 'x.php.pdf' ... successful"
> lines. That's expected. Those files end in `.pdf`, which the fix allows. fuxploider finds
> only one valid extension (pdf), and the triage doesn't count allowed types as a finding.

To delete the patched images afterwards: `docker rmi $(docker images -q 'cyb331/*')`.

---

## 4. Troubleshooting

| Symptom | Fix |
|---|---|
| `permission denied ... docker.sock` | Add yourself to the docker group (1.1), then log out and back in. |
| Report says **Playwright: not run / not installed** | Do step 1.3. Check: `.venv/bin/python3 -c "import playwright"`. |
| `Can not perform a '--user' install` or `externally-managed-environment` | Don't use `pip install --user` or system pip. Use the project `.venv` (1.3). |
| fuxploider fails with `a bytes-like object is required` | `~/security-tools/fuxploider/.venv/bin/pip install "requests<2.33"` |
| Report says **fuxploider: not installed** | Clone it to `~/security-tools/fuxploider` (1.5) or set `FUXPLOIDER`. |
| SQL injection (or anything) **not detected** on a normal `lab_up.sh` run | A patched container from the before/after demo is still running. Run `./scripts/lab_up.sh --stop` (or `docker rm -f juice-shop`), then run again. |
| `DEPRECATED: The legacy builder is deprecated` during before/after | Harmless warning from `docker build`. Ignore it. |
| `ERROR: this is the read-only share` | Clone into your home folder (1.2) and run from there. |
| Port 3000 already in use | `docker rm -f juice-shop`, or stop whatever else is on 3000. |

---

## 5. Project layout

```
scripts/    lab_up.sh             one command: start target, scan, triage, open report
            before_after.sh       before/after demo: stock scan -> apply all 3 fixes -> rescan
            sqli_before_after.sh  older SQLi-only before/after
target/     run_juiceshop.sh      start/stop the local Juice Shop container
scanners/   run_sqlmap.sh         SQLi scan of the login email parameter
            run_playwright.sh/.py DOM XSS check in a real headless browser
            run_fuxploider.sh     file-upload scan of POST /file-upload
pipeline/   run_pipeline.py       runs the scanners (local-only guard, timeouts, logs)
            triage.py             per-tool parsers -> dedupe -> rank -> report.html/findings.json
fix/        sqli/ xss/ upload/  one defined fix per class (Dockerfile + diff)
docs/       BEFORE_AFTER.md, SQLI_BEFORE_AFTER.md, FILE_UPLOAD.md, ARCHITECTURE.md, captured demo output
branch_plans/ each member's task and status
results/    (generated, not committed)
```

The pipeline's own Python uses only the standard library. `requirements.txt` lists
the external tools. `Dockerfile` and `docker-compose.yml` are an optional all-in-one
container setup. The verified way to run the project is the VM setup above.

## Team

Nick Bibelhausen (SQLi + before/after fix), Alec Bruns (orchestration + triage),
Liam Kotnik (XSS / Playwright), Aerin (file upload / fuxploider). See `branch_plans/`.
