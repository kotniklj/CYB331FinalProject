# Unrestricted file upload — how it's detected

**Class:** Unrestricted File Upload · **CWE-434** · **OWASP A04:2021 Insecure Design** · **High**
**Tool:** fuxploider · **Endpoint:** `POST /file-upload`, multipart field `file`

## The weakness

Juice Shop's complaint page (`/#/complain`) only lets the browser pick `.pdf` or `.zip`
files. That restriction lives in the Angular front end. The server endpoint behind it,
`POST /file-upload`, does not enforce it: anything under 100 kB is accepted with
`204 No Content`. Juice Shop marks this as the **"Upload Type"** challenge, and it shows
as solved after a scan.

## How the pipeline finds it

`/file-upload` is an API, not an HTML page with a form, so fuxploider's automatic form
detection has nothing to find. `scanners/run_fuxploider.sh` runs it in manual-form mode:

```
fuxploider.py -u http://127.0.0.1:3000/file-upload -m --input-name file \
    --form-action /file-upload --not-regex "Error|error|not allowed|blocked" -n 30 -T 4
```

* `-m --input-name file --form-action /file-upload`: post straight to the real endpoint.
* `--not-regex`: Juice Shop answers a rejected upload with an error page, and an accepted
  one with an empty 204.
* `-n 30`: recon with the 30 most common extensions, then fuxploider's payload phase
  tries server-side script types (.php, .phtml, .php5, mixed case, ...) under several MIME types.
* `localhost` becomes `127.0.0.1` because fuxploider's URL check rejects `localhost`.

Result on Juice Shop v20.5.0: every extension tried is accepted, including types that
should never be accepted, such as `.php`, `.phtml`, `.html`, `.svg` and `.htaccess`.
`pipeline/triage.py` turns that into **one** finding (one hit per accepted extension).
It's rated **likely** because the server takes the dangerous file. It isn't
**confirmed**, because fuxploider can't execute the file.

## Limits (be honest in the report)

* No code execution: Juice Shop runs on Node.js, so an uploaded `.php` is stored and never
  run. The real risk is stored files the app never meant to accept, and in a different
  stack, code execution.
* fuxploider needs `requests < 2.33`. Newer `requests` crashes it with
  "a bytes-like object is required"; see the README install steps.
* The scan makes about 14,000 upload requests (around 30 s locally). Local target only.
