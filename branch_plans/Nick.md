# Branch: `Nick` — SQL injection (sqlmap) + before/after fix

**Owner:** Nick

## Status (2026-11-29): done

| Task | Status |
|------|--------|
| 1. sqlmap flags `email` at `/rest/user/login` | Done. `run_sqlmap.sh` (`--ignore-code=401 --level=5 --risk=3 --dbms=sqlite`) confirms boolean-based blind SQLi on SQLite |
| 2. Harden sqlmap triage | Done. Only confirmed-injection lines count, and a clean run reports "no finding" (checked on both runs) |
| 3. Before/after fix | Done. `./scripts/sqli_before_after.sh`: before **DETECTED**, after **no finding** |

## What's on this branch

| Path | What |
|------|------|
| `fix/sqli/login.vulnerable.js` | Juice Shop v20.5.0 `build/routes/login.js`, unmodified |
| `fix/sqli/login.patched.js` | Same file with the parameterized query |
| `fix/sqli/login.diff` | The fix: one line changed |
| `fix/sqli/Dockerfile` | Patched image = stock image + patched `login.js` |
| `scripts/sqli_before_after.sh` | One command: stock → scan → patched → scan → summary (`--show` for the live demo) |
| `pipeline/triage.py` | Hardened sqlmap signals |
| `docs/SQLI_BEFORE_AFTER.md` | Writeup for the report and slides |
| `docs/sqli-demo/` | Captured before/after output (sqlmap, findings, reports, login checks) |

## Done criteria

- [x] Pipeline reports SQL Injection **DETECTED** (CWE-89, A03) against stock Juice Shop.
- [x] After the fix, the same run reports no SQLi finding.
- [x] Short writeup of the fix in `docs/` for the report/slides.
