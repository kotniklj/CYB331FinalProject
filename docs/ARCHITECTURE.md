# Architecture

```
  ┌──────────────┐   HTTP    ┌──────────────────────┐
  │ scanners/    │──────────▶│ Local Juice Shop      │
  │ sqlmap       │           │ (docker, localhost:3000)
  │ playwright   │◀──────────│  intentionally vuln.  │
  │ fuxploider   │  findings └──────────────────────┘
  └──────┬───────┘
         │ raw output -> results/*.txt
         ▼
  ┌──────────────┐
  │ triage.py    │  parse -> dedupe -> map CWE/OWASP -> rank
  └──────┬───────┘
         │ findings.json
         ▼
  ┌──────────────┐
  │ report.html  │  scoreboard: class / tool / CWE / severity / status
  └──────────────┘
```

## Components

| Stage | File | Responsibility |
|-------|------|----------------|
| Target | `target/run_juiceshop.sh` | Start/stop the local Juice Shop container |
| Scan — SQLi | `scanners/run_sqlmap.sh` | sqlmap against the login `email` param |
| Scan — XSS | `scanners/run_playwright.sh` (+ `.py`) | Headless browser loads the search `q` DOM-XSS payload and confirms JS execution |
| Scan — Upload | `scanners/run_fuxploider.sh` | fuxploider (manual-form mode) against `POST /file-upload`, field `file` |
| Orchestrate | `pipeline/run_pipeline.py` | Runs scanners; **local-only** guard |
| Triage | `pipeline/triage.py` | Findings, CWE/OWASP mapping, ranking, report |
| One-command | `scripts/lab_up.sh` | Target → scan → triage → open report |

## Vulnerability-class mapping

| Class | Tool | Endpoint | CWE | OWASP | Severity |
|-------|------|----------|-----|-------|----------|
| SQL Injection | sqlmap | `/rest/user/login` (email) | CWE-89 | A03 Injection | High |
| Cross-Site Scripting | Playwright | `/#/search` (q) | CWE-79 | A03 Injection | Medium |
| Unrestricted File Upload | fuxploider | `/file-upload` | CWE-434 | A04 Insecure Design | High |

## Isolation

All testing targets a self-run Juice Shop container on `localhost`. The pipeline
refuses any non-local/non-private target. No shared or public instance is ever
touched.

## Known limitations (be honest in the report)

- Triage uses simple string signals in each tool's output; false negatives are
  possible if a tool changes its wording. Each member hardens their own class.
- Dalfox was dropped: the search XSS is DOM-based (client-side Angular), which a
  server-response scanner never sees (it scanned the JSON REST API and found 0).
  Playwright replaces it and only reports XSS when a unique-marker alert fires.
  Only the search-bar DOM XSS is checked; other XSS challenges are not covered.
- fuxploider shows the server **accepts** dangerous file types (.php, .html, .svg, ...);
  it cannot show code execution, because Juice Shop is Node.js and never runs them.
  See `docs/FILE_UPLOAD.md`.
