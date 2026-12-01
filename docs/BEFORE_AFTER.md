# Before/after: all three classes

The assignment asks for "the pipeline run against Juice Shop as-is (showing it catches
known SQLi, XSS, and file-upload issues), then run again after a defined fix is applied
to confirm the finding clears." This is that demo.

```bash
./scripts/before_after.sh                       # before + after, all three fixes
./scripts/before_after.sh --fixes "xss upload"  # after = only these fixes (attribution check)
./scripts/before_after.sh --show                # live demo: opens Juice Shop + both reports
```

**Target:** local OWASP Juice Shop `bkimminich/juice-shop:v20.5.0` on `localhost:3000`.
**Pipeline:** `pipeline/run_pipeline.py` with all three scanners, then `pipeline/triage.py`.
It is the same command, with the same flags, both times.

## Result (captured 2026-12-01)

| Class | CWE | Tool | Before (stock) | After (fixed) |
|-------|-----|------|----------------|---------------|
| SQL Injection | CWE-89 | sqlmap | **DETECTED** (confirmed: boolean + time-based blind) | not detected ("does not seem to be injectable") |
| XSS (DOM, search) | CWE-79 | Playwright | **DETECTED** (confirmed: payload's `alert(marker)` fired) | not detected (no dialog, payload not rendered) |
| File Upload | CWE-434 | fuxploider | **DETECTED** (likely: 34 extensions accepted, including `.php`, `.phtml`, `.jsp`, `.svg`, `.htaccess`) | not detected (only `.pdf` accepted, which is the policy) |

Manual checks the script runs against each container. These don't depend on any scanner:

| Check | Before | After |
|-------|--------|-------|
| Login with `' OR 1=1--` | 200, logged in as **admin** | 401 Invalid email or password |
| Real login (jim) | 200 | 200 |
| `POST /file-upload` `shell.php` | 204 accepted | 400 File type not allowed |
| `POST /file-upload` `page.html` | 204 accepted | 400 File type not allowed |
| `POST /file-upload` `claim.pdf` | 204 accepted | 204 accepted |

Raw evidence is in [`before-after-demo/`](before-after-demo/): `SUMMARY.txt`, plus each
phase's `findings.json`, `report.html`, `manual_checks.txt`, sqlmap/Playwright output, a
Playwright screenshot and a fuxploider excerpt. The full fuxploider log is 2.6 MB and is
regenerated in `results/before-after/`.

**Attribution check.** With `--fixes "xss upload"` the after image leaves out the SQLi
fix. In that run SQLi stays **DETECTED** and XSS and upload clear, so each finding
clears because of its own fix and not because the container was rebuilt
(captured in [`before-after-demo/SUMMARY_fixes_xss_upload_only.txt`](before-after-demo/SUMMARY_fixes_xss_upload_only.txt)).

## The three fixes

Each fix changes one file in the stock image. Each `fix/<class>/Dockerfile` takes a
`JUICE_SHOP_IMAGE` build argument, so the script stacks them like this:
stock → `+sqli` → `+xss` → `+upload`.

### SQL injection: parameterized login query (`fix/sqli/`)

`build/routes/login.js` built its SQL from the request body with a template string. The
fix sends email and password hash as bound `?` parameters. For details, see
[`SQLI_BEFORE_AFTER.md`](SQLI_BEFORE_AFTER.md).

### XSS: stop bypassing Angular's sanitizer (`fix/xss/`)

The search results page binds the search term to `[innerHTML]`. Juice Shop deliberately
marks the term as trusted first:

```diff
-      this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
+      this.searchValue = queryParam
```

Angular's built-in sanitizer now runs on the term and strips `<iframe>`, `javascript:`
URLs and event handlers before they reach the DOM. Juice Shop ships the frontend
pre-compiled, so the Dockerfile makes the same change in `frontend/dist/frontend/main.js`
(`this.searchValue=this.sanitizer.bypassSecurityTrustHtml(t)` → `this.searchValue=t`).
The build **fails** unless that string appears exactly once, so a different Juice Shop
version can't silently produce an unpatched "after" image. See
[`fix/xss/main.js.diff`](../fix/xss/main.js.diff).

### File upload: enforce the allowlist on the server (`fix/upload/`)

The complaint form lets the browser pick only `.pdf` and `.zip`, but
`checkFileType()` in `build/routes/fileUpload.js` only *recorded* whether a bad type was
uploaded (for the challenge) and then called `next()` anyway. The fix rejects everything
else:

```diff
+    const permittedFileTypes = ['pdf', 'zip'];
+    if (!fileType || !permittedFileTypes.includes(fileType)) {
+        res.status(400).json({ error: 'File type not allowed. Only .pdf and .zip files can be uploaded.' });
+        return;
+    }
     next();
```

See [`fix/upload/fileUpload.diff`](../fix/upload/fileUpload.diff).

**Triage change that goes with it.** fuxploider reports every extension the server
accepts, including `.pdf`. `TOOLS["fuxploider"]["allowed_ext"]` in `pipeline/triage.py`
lists the policy's types (`pdf`, `zip`), and accepting those no longer counts as a
finding. Without that change, a correctly fixed server would still show a "possible"
upload finding just for accepting PDFs.

## Pipeline bugs found while building this

* **`scanners/run_fuxploider.sh` broke on macOS.** The `localhost` → `127.0.0.1`
  rewrite used `${URL/\/\/localhost/\/\/127.0.0.1}`. bash 3.2 (macOS) keeps the
  backslashes, so fuxploider got `http:\/\/127.0.0.1...` and every upload threw
  `InvalidSchema`. The script now uses `sed`.
* **That crash looked like a clean scan.** fuxploider exited 0 and triage found no hits,
  so the pipeline said "no findings", and in an after run that reads as "fix worked". Now
  `run_fuxploider.sh` exits 1 when the output has tracebacks and no successful upload. And
  `before_after.sh` reports a scanner the pipeline marks FAILED as **FAILED**, never as
  "not detected".

## Limits (say these in the report)

* **One instance per class.** Each fix covers the endpoint the scanner tests: login
  (`email`), search (`q`) and `/file-upload`. Juice Shop has other SQLi/XSS/upload
  flaws, such as product search SQLi, `/profile/image/file` and other `bypassSecurityTrustHtml`
  calls. These fixes leave them in place, and the scans don't target them.
* **Upload: extension, not content.** After the fix, fuxploider still gets
  `shell.php.pdf` with MIME type `application/x-httpd-php` accepted. That file is stored
  as a `.pdf` and Node never executes it, so it's within policy. But the server checks
  only the final extension. It doesn't check the MIME type or the file's magic bytes. A
  fuller fix would also check content and store uploads outside the web root under
  random names.
* **"Not detected" is evidence, not proof.** sqlmap ran at `--level=5 --risk=3`. Playwright
  tested one payload. The code changes are what remove the flaws, and the scans confirm
  the specific attacks no longer work.
* We patch compiled JS in the container rather than rebuilding Juice Shop from TypeScript.
  The equivalent source changes are in the `.diff` files.
