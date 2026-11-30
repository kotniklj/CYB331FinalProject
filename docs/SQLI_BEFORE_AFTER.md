# SQL Injection — before/after fix (Nick)

**Class:** SQL Injection · **CWE-89** · **OWASP A03:2021 Injection** · **High**
**Tool:** sqlmap · **Endpoint:** `POST /rest/user/login`, JSON field `email`
**Target:** local OWASP Juice Shop `bkimminich/juice-shop:v20.5.0` on `localhost:3000`

## Result (captured 2026-11-29)

| Run | Juice Shop | Pipeline SQLi finding | `' OR 1=1--` login | Real login (jim) |
|-----|-----------|------------------------|--------------------|------------------|
| **Before** | stock image | **DETECTED** (boolean-based blind, SQLite) | HTTP 200, logged in as **admin@juice-sh.op** | HTTP 200 |
| **After** | same image + patched `login.js` | **no finding** ("does not seem to be injectable") | HTTP 401 Invalid email or password | HTTP 200 |

The exact same scan (`scanners/run_sqlmap.sh`, `--level=5 --risk=3`, about 1,000
requests) runs both times. The only difference between the two targets is one line
in one file. The fix stops the bypass and real users can still log in.

Raw evidence: [`docs/sqli-demo/`](sqli-demo/), with sqlmap output, `findings.json`,
`report.html` and the manual login checks for each run, plus `SUMMARY.txt`.

## The vulnerability

Juice Shop's compiled login route (`build/routes/login.js`, line 64) builds its SQL
by pasting the request body straight into the query string:

```js
models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, ...)
```

An email of `' OR 1=1--` closes the string literal, makes the `WHERE` clause always
true, and comments out the password check, so the first user in the table (admin)
is returned. sqlmap found the same flaw on its own:

```
Parameter: JSON email ((custom) POST)
    Type: boolean-based blind
    Title: OR boolean-based blind - WHERE or HAVING clause (NOT)
    Payload: {"email":"test@test.com' OR NOT 3594=3594-- gvSS","password":"test"}
back-end DBMS: SQLite
```

## The fix: parameterized query

([`fix/sqli/login.diff`](../fix/sqli/login.diff))

```diff
-        models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: user_1.UserModel, plain: true })
+        // CYB331 FIX (CWE-89): parameterized query. The email and password hash are sent to
+        // SQLite as bound values (?), so a quote in the input can no longer change the SQL.
+        models.sequelize.query('SELECT * FROM Users WHERE email = ? AND password = ? AND deletedAt IS NULL', { replacements: [String(req.body.email || ''), security.hash(String(req.body.password || ''))], model: user_1.UserModel, plain: true })
```

* The SQL text is now a constant. User input never becomes part of it.
* Sequelize sends `email` and the password hash as **bound parameters**, so
  `' OR 1=1--` is compared as a literal email address and matches nobody.
* `String(...)` stops a JSON object or array in the body from being passed
  through as something other than a plain value.
* Behaviour for real users is unchanged: same query, same result row, same JWT.

The patched image ([`fix/sqli/Dockerfile`](../fix/sqli/Dockerfile)) starts `FROM` the
same pinned Juice Shop image and copies over only `build/routes/login.js`. That way
the before/after comparison changes a single variable.

## How to reproduce (in the VM)

```bash
cp -r /mnt/cyb331/CYB331FinalProject ~/cyb331 && cd ~/cyb331   # writable copy
./scripts/sqli_before_after.sh          # before + after, ~5 min
#   ./scripts/sqli_before_after.sh before   or   ... after   to run one side
```

**Live demo:** `./scripts/sqli_before_after.sh --show` opens Juice Shop's login page in the
browser for each phase and pauses so you can type `' OR 1=1--` yourself (it gets you in as
admin before the fix and fails after it). Press Enter to run the scan. At the end it opens
both reports and leaves the patched Juice Shop running. Stop it with `docker rm -f juice-shop`.

Needs Docker and sqlmap (`sudo apt install -y docker.io sqlmap`). Results go to
`results/sqli-demo/{before,after}/` and `results/sqli-demo/SUMMARY.txt`. Open the two
`report.html` files side by side for the slide.

## Triage hardening (branch task 2)

On main, `pipeline/triage.py` is Alec's multi-parser triage. Its sqlmap parser reads
sqlmap's injection-point summary block and its "parameter ... is vulnerable" lines, and
it reports each technique as a **confirmed** hit, all deduplicated into one SQLi finding
for `/rest/user/login (email)`. From Nick's branch we kept one hardening change: the
loose fallback signal `the back-end DBMS is` is gone, because `--dbms=sqlite` can make it
appear without any confirmed injection. A clean run, with sqlmap's "not injectable"
verdict, gives **0 findings**. Checked on both captured runs: before has 1 confirmed SQLi
(3 raw hits), after has none.

## Limits (be honest in the report)

* This fixes the **login** query only. Juice Shop has other SQL injection points
  (for example product search, `/rest/products/search?q=`) that this change does
  not touch, and the scan does not target them.
* sqlmap reporting "not injectable" means it found nothing at `--level=5 --risk=3`.
  It is strong evidence, not a proof. The code change is what removes the flaw.
* We patch the compiled JS in the container rather than rebuilding Juice Shop
  from TypeScript source. The same change applies to `routes/login.ts`.
