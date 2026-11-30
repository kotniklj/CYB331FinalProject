# Branch: `Liam` — Cross-Site Scripting (Playwright)

**Owner:** Liam

## Goal

Own the **XSS** class. Dalfox was dropped (the search XSS is DOM-based and
invisible to a server-response scanner), so XSS is verified with Playwright:
a headless browser loads the payload and confirms JavaScript actually runs.

## Tasks

1. Keep `scanners/run_playwright.py` reporting a **confirmed** DOM XSS
   (`javascript:alert` payload with a unique marker caught by the dialog hook).
2. Make sure `pipeline/triage.py` shows XSS as DETECTED from `playwright.json`.
3. Write the before/after: apply a fix, re-run, finding clears.

## Done criteria

- Pipeline reports Cross-Site Scripting **DETECTED** (CWE-79, A03) for the
  search-bar DOM XSS.
- Short note in `docs/` on which XSS challenges are caught vs missed and why.
