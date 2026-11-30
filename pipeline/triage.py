#!/usr/bin/env python3
"""
triage.py — turn the scanners' raw output into ranked, de-duplicated findings.

Pipeline
--------
    results/<tool>.txt
        -> per-tool parser   -> raw HITS      (one per thing a tool reported)
        -> dedupe()          -> FINDINGS      (one per unique weakness)
        -> rank              -> results/findings.json
                                results/report.html
                                console summary table

A *hit* is one report from one tool, e.g. "sqlmap: parameter `email` is
injectable via time-based blind". A *finding* is one underlying weakness.
Hits are merged into the same finding when they share a de-duplication key:

    (vulnerability class, endpoint, parameter)

So the same bug reported via several payloads, several techniques, or by
several tools becomes ONE row that lists every tool that saw it. Different
bugs in the same OWASP category (e.g. SQLi and XSS, both A03) stay separate
because their class differs.

Consistent mapping
------------------
CWE / OWASP / severity live in CLASS_META only, keyed by vulnerability class,
not by tool. Every tool that reports a class gets the same mapping.

Adding a tool
-------------
Write a parser `parse_<tool>(text, cfg) -> list[hit]` (build hits with
make_hit) and register it in TOOLS. Its hits are merged with everyone
else's automatically.

Usage
-----
    python3 pipeline/triage.py                 # reads/writes ./results
    python3 pipeline/triage.py --results DIR   # e.g. a folder of test output
"""
import argparse
import html
import json
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"

# --------------------------------------------------------------------------
# 1. Vulnerability classes: the ONE place CWE / OWASP / severity are defined
# --------------------------------------------------------------------------
CLASS_META = {
    "sqli": {
        "vuln": "SQL Injection",
        "cwe": "CWE-89",
        "cwe_name": "Improper Neutralization of Special Elements used in an SQL Command",
        "owasp": "A03:2021 Injection",
        "severity": "High",
    },
    "xss": {
        "vuln": "Cross-Site Scripting",
        "cwe": "CWE-79",
        "cwe_name": "Improper Neutralization of Input During Web Page Generation",
        "owasp": "A03:2021 Injection",
        "severity": "Medium",
    },
    "file_upload": {
        "vuln": "Unrestricted File Upload",
        "cwe": "CWE-434",
        "cwe_name": "Unrestricted Upload of File with Dangerous Type",
        "owasp": "A04:2021 Insecure Design",
        "severity": "High",
    },
}

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

# How sure we are that a hit is real:
#   confirmed - the tool exploited / verified it (sqlmap injection point,
#               Dalfox [V], fuxploider code execution)
#   likely    - strong signal but not verified (Dalfox [R], dangerous
#               extension accepted)
#   possible  - weak signal (benign extension accepted, or only the loose
#               fallback string signals matched)
CONFIDENCE_RANK = {"confirmed": 0, "likely": 1, "possible": 2}

ANSI_ESCAPES = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


# --------------------------------------------------------------------------
# 2. Hits and normalization
# --------------------------------------------------------------------------
def make_hit(tool, vclass, endpoint, param, evidence, confidence, technique=""):
    """One report from one tool. `endpoint` may be a full URL or a path."""
    assert vclass in CLASS_META, f"unknown vulnerability class {vclass!r}"
    assert confidence in CONFIDENCE_RANK, f"unknown confidence {confidence!r}"
    return {
        "tool": tool,
        "class": vclass,
        "endpoint": endpoint,
        "param": param,
        "technique": technique,
        "confidence": confidence,
        "evidence": " ".join(evidence.split())[:220],
    }


def norm_endpoint(ep):
    """Reduce a URL or path to a comparable endpoint.

    'http://localhost:3000/rest/user/login/?x=1' -> '/rest/user/login'
    '/REST/user//login'                          -> '/rest/user/login'
    SPA routes keep their fragment, since that's where Juice Shop's
    client-side pages live:
    'http://localhost:3000/#/search?q=<x>'       -> '/#/search'
    """
    if not ep:
        return ""
    parts = urlsplit(ep.strip())
    path = re.sub(r"/{2,}", "/", parts.path or "/")
    if len(path) > 1:
        path = path.rstrip("/")
    frag = parts.fragment
    if frag.startswith("/"):
        frag_path = frag.split("?", 1)[0].rstrip("/") or "/"
        path = path.rstrip("/") + "/#" + frag_path
    return path.lower()


def norm_param(p):
    """'JSON email' (sqlmap's label for a JSON body field) -> 'email'."""
    p = (p or "").strip().lower()
    return re.sub(r"^(json|xml|multipart|soap)\s+", "", p)


def _first(pattern, text, flags=0):
    m = re.search(pattern, text, flags)
    return m.group(1).strip() if m else None


# --------------------------------------------------------------------------
# 3. Per-tool parsers: raw text -> list of hits
# --------------------------------------------------------------------------
def parse_sqlmap(text, cfg):
    hits = []
    endpoint = (_first(r"testing URL '([^']+)'", text)
                or _first(r"target URL[^'\n]*'(https?://[^']+)'", text)
                or cfg["endpoint"])
    dbms = _first(r"back-end DBMS(?:\s+is|:)\s+(.+?)\s*$", text, re.M | re.I)
    dbms_note = f" (DBMS: {dbms})" if dbms else ""

    # a) The summary block sqlmap prints once it has confirmed injection:
    #    ---
    #    Parameter: JSON email ((custom) POST)
    #        Type: boolean-based blind
    #        Title: ...
    #        Payload: ...
    #    ---
    block_re = (r"(?:identified|resumed) the following injection point.*?\n"
                r"---\s*\n(.*?)\n---")
    for block in re.findall(block_re, text, re.S | re.I):
        param = place = None
        current = None
        for line in block.splitlines():
            m = re.match(r"\s*Parameter:\s*(.+?)\s*\((.+)\)\s*$", line)
            if m:
                param, place = m.group(1), m.group(2)
                continue
            m = re.match(r"\s*Type:\s*(.+?)\s*$", line)
            if m and param:
                current = make_hit(
                    cfg["label"], "sqli", endpoint, param,
                    f"{place} parameter '{param}' injectable — {m.group(1)}{dbms_note}",
                    "confirmed", m.group(1))
                hits.append(current)
                continue
            m = re.match(r"\s*Payload:\s*(.+?)\s*$", line)
            if m and current:
                current["evidence"] = (current["evidence"] + f" | payload: {m.group(1)}")[:220]

    # b) Log lines, e.g.
    #    [INFO] (custom) POST parameter 'JSON email' is vulnerable. Do you want ...
    #    [INFO] ... parameter 'email' appears to be 'AND boolean-based ...' injectable
    log_re = (r"^.*?parameter '([^']+)' (?:is vulnerable|"
              r"(?:appears to be|is) '[^']+' injectable).*$")
    for m in re.finditer(log_re, text, re.M | re.I):
        hits.append(make_hit(cfg["label"], "sqli", endpoint, m.group(1),
                             m.group(0).strip(), "confirmed"))
    return hits


XSS_MARKERS = re.compile(r"[<>\"']|alert|prompt|confirm|onerror|onload|javascript:", re.I)


def _xss_location(url, default_param):
    """Work out which query parameter carried the payload in a Dalfox PoC URL.
    Handles SPA URLs where the query string sits inside the #fragment."""
    parts = urlsplit(url)
    query = parts.query
    if parts.fragment.startswith("/") and "?" in parts.fragment:
        query = parts.fragment.split("?", 1)[1]
    params = parse_qsl(query, keep_blank_values=True)
    for name, value in params:
        if XSS_MARKERS.search(value):
            return name
    if len(params) == 1:
        return params[0][0]
    return default_param


def parse_dalfox(text, cfg):
    hits = []
    target = _first(r"Target\s+(https?://\S+)", text)

    # [POC][V][GET][inHTML-none(1)-URL] http://localhost:3000/...?q=<payload>
    #   V = verified in a headless browser, R = payload reflected,
    #   G = grep/pattern match (usually NOT an XSS, e.g. an SQL error string)
    poc_re = re.compile(r"\[POC\]\[([A-Z])\]\[([A-Z]+)\]\[([^\]]*)\]\s+(\S+)")
    for m in poc_re.finditer(text):
        kind, method, where, url = m.groups()
        if kind == "G":
            continue
        target = target or url
        hits.append(make_hit(
            cfg["label"], "xss", url, _xss_location(url, cfg["param"]),
            f"[{kind}][{method}][{where}] {url}",
            "confirmed" if kind == "V" else "likely",
            "verified in browser" if kind == "V" else "payload reflected"))

    # [V] Triggered XSS Payload (found DOM Object): q=<svg/onload=alert(1)>
    for m in re.finditer(r"\[V\]\s+Triggered XSS Payload[^:]*:\s*([^=\s]+)=(.*)$",
                         text, re.M):
        hits.append(make_hit(cfg["label"], "xss", target or cfg["endpoint"],
                             m.group(1), m.group(0).strip(), "confirmed",
                             "verified in browser"))
    return hits


DANGEROUS_EXT = {
    "php", "php3", "php4", "php5", "php7", "phtml", "phar", "pht", "shtml",
    "jsp", "jspx", "asp", "aspx", "asa", "cer", "cgi", "pl", "py", "sh",
    "exe", "html", "htm", "svg", "js", "xml",
}


def parse_fuxploider(text, cfg):
    hits = []
    endpoint = cfg["endpoint"]
    ext_patterns = [
        r"[Ee]xtension\s+'?\.?([A-Za-z0-9]+)'?\s+(?:seems|is)\s+valid",
        r"accepted extension[s]?\W+\.?([A-Za-z0-9]+)",
    ]
    for pat in ext_patterns:
        for m in re.finditer(pat, text, re.I):
            ext = m.group(1).lower()
            hits.append(make_hit(
                cfg["label"], "file_upload", endpoint, cfg["param"],
                f"server accepted a .{ext} upload — {m.group(0).strip()}",
                "likely" if ext in DANGEROUS_EXT else "possible",
                f".{ext} accepted"))
    for m in re.finditer(r"^.*code execution obtained.*$", text, re.I | re.M):
        hits.append(make_hit(cfg["label"], "file_upload", endpoint, cfg["param"],
                             m.group(0).strip(), "confirmed", "code execution"))
    return hits


# --------------------------------------------------------------------------
# 4. Tool registry
# --------------------------------------------------------------------------
# endpoint/param: where the pipeline points each tool. Used when the tool's
# output doesn't name the endpoint/parameter itself (sqlmap and fuxploider
# usually don't). Keep these in sync with the scan scripts.
#
# legacy: the loose string signals from the first version of this script.
# They are ONLY used if the parser finds nothing, so an unexpected output
# format still shows up (as a 'possible' hit) instead of silently vanishing.
TOOLS = {
    "sqlmap": {
        "label": "sqlmap", "parser": parse_sqlmap,
        "endpoint": "/rest/user/login", "param": "email",
        # No bare "back-end DBMS" signal: sqlmap can print it from --dbms alone,
        # without a confirmed injection (checked on the patched before/after run).
        "legacy": ("sqli", [r"parameter '[^']+' is vulnerable",
                            r"identified the following injection"]),
    },
    "dalfox": {
        "label": "Dalfox", "parser": parse_dalfox,
        "endpoint": "/rest/products/search", "param": "q",
        "legacy": ("xss", [r"\[POC\]\[[RV]\]", r"triggered", r"\bVULN\b", r"Found.*XSS"]),
    },
    "fuxploider": {
        "label": "fuxploider", "parser": parse_fuxploider,
        "endpoint": "/file-upload", "param": "file",
        "legacy": ("file_upload", [r"found valid", r"successfully uploaded",
                                   r"accepted extension", r"valid extension"]),
    },
}


def legacy_hits(cfg, text):
    vclass, signals = cfg["legacy"]
    for sig in signals:
        for line in text.splitlines():
            if re.search(sig, line, re.I):
                return [make_hit(cfg["label"], vclass, cfg["endpoint"], cfg["param"],
                                 line.strip(), "possible", "fallback signal")]
    return []


def collect_hits(results_dir):
    """Run every registered parser. Returns (hits, per-tool status)."""
    hits, status = [], []
    for key, cfg in TOOLS.items():
        path = results_dir / f"{key}.txt"
        entry = {"tool": cfg["label"], "file": path.name, "hits": 0, "method": ""}
        if not path.exists():
            entry["status"] = "not run"
        else:
            text = ANSI_ESCAPES.sub("", path.read_text(errors="ignore"))
            if not text.strip():
                entry["status"] = "empty output"
            else:
                tool_hits = cfg["parser"](text, cfg)
                entry["method"] = "parser"
                if not tool_hits:
                    tool_hits = legacy_hits(cfg, text)
                    entry["method"] = "fallback signals" if tool_hits else "parser"
                entry["hits"] = len(tool_hits)
                entry["status"] = "ok" if tool_hits else "no findings"
                hits.extend(tool_hits)
        status.append(entry)
    return hits, status


# --------------------------------------------------------------------------
# 5. De-duplication and ranking
# --------------------------------------------------------------------------
def dedupe(hits):
    """Merge hits that describe the same weakness into one finding."""
    groups = {}
    for h in hits:
        key = (h["class"], norm_endpoint(h["endpoint"]), norm_param(h["param"]))
        groups.setdefault(key, []).append(h)

    findings = []
    for (vclass, endpoint, param), group in groups.items():
        meta = CLASS_META[vclass]
        evidence, seen = [], set()
        for h in sorted(group, key=lambda h: CONFIDENCE_RANK[h["confidence"]]):
            line = f"[{h['tool']}] {h['evidence']}"
            if line not in seen:
                seen.add(line)
                evidence.append(line)
        findings.append({
            "class": vclass,
            "vuln": meta["vuln"],
            "cwe": meta["cwe"],
            "cwe_name": meta["cwe_name"],
            "owasp": meta["owasp"],
            "severity": meta["severity"],
            "endpoint": endpoint,
            "param": param,
            "tools": sorted({h["tool"] for h in group}, key=str.lower),
            "techniques": sorted({h["technique"] for h in group if h["technique"]}),
            "confidence": min((h["confidence"] for h in group), key=CONFIDENCE_RANK.get),
            "hit_count": len(group),
            "evidence": evidence,
        })

    findings.sort(key=lambda f: (SEVERITY_RANK.get(f["severity"], 9),
                                 CONFIDENCE_RANK[f["confidence"]],
                                 -len(f["tools"]), f["vuln"], f["endpoint"]))
    for i, f in enumerate(findings, 1):
        f["id"] = f"F{i}"
    return findings


# --------------------------------------------------------------------------
# 6. Output
# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--results", type=Path, default=RES,
                    help="folder with <tool>.txt files; outputs are written here too")
    args = ap.parse_args()
    results_dir = args.results
    results_dir.mkdir(parents=True, exist_ok=True)

    hits, status = collect_hits(results_dir)
    findings = dedupe(hits)
    detected = {f["class"] for f in findings}
    not_detected = [{"class": c, **{k: m[k] for k in ("vuln", "cwe", "owasp")}}
                    for c, m in CLASS_META.items() if c not in detected]
    summary = {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "raw_hits": len(hits),
        "unique_findings": len(findings),
        "classes_detected": len(detected),
        "classes_total": len(CLASS_META),
        "tools_run": sum(1 for s in status if s["status"] != "not run"),
        "tools_total": len(status),
    }

    (results_dir / "findings.json").write_text(json.dumps({
        "summary": summary, "findings": findings, "not_detected": not_detected,
        "tools": status, "raw_hits": hits,
    }, indent=2))
    (results_dir / "report.html").write_text(
        render_report(summary, findings, not_detected, status))
    print_summary(summary, findings, not_detected, status, results_dir)


def print_summary(summary, findings, not_detected, status, results_dir):
    cols = f"{'ID':<4}{'SEVERITY':<9}{'VULNERABILITY':<26}{'LOCATION':<30}{'FOUND BY':<20}{'HITS':>4}  CONFIDENCE"
    print("\n" + cols)
    print("-" * len(cols))
    for f in findings:
        loc = f"{f['endpoint']} ({f['param']})" if f["param"] else f["endpoint"]
        print(f"{f['id']:<4}{f['severity']:<9}{f['vuln']:<26}{loc[:29]:<30}"
              f"{', '.join(f['tools'])[:19]:<20}{f['hit_count']:>4}  {f['confidence']}")
    for n in not_detected:
        print(f"{'-':<4}{'-':<9}{n['vuln']:<26}{'not detected this run'}")
    print("-" * len(cols))
    for s in status:
        extra = f"{s['hits']} hit(s) via {s['method']}" if s["status"] == "ok" else s["status"]
        print(f"  {s['tool']:<12}{extra}")
    print(f"\n{summary['raw_hits']} raw hit(s) -> {summary['unique_findings']} unique findings | "
          f"{summary['classes_detected']}/{summary['classes_total']} classes detected | "
          f"report: {results_dir / 'report.html'}")


def render_report(summary, findings, not_detected, status):
    e = lambda x: html.escape(str(x), quote=True)  # everything from scanner output is untrusted

    rows = []
    for f in findings:
        cwe_num = f["cwe"].split("-")[-1]
        tools = "".join(f"<span class='chip'>{e(t)}</span>" for t in f["tools"])
        techniques = (f"<div class='sub'>{e(', '.join(f['techniques']))}</div>"
                      if f["techniques"] else "")
        shown = f["evidence"][:8]
        more = len(f["evidence"]) - len(shown)
        ev = "".join(f"<li><code>{e(x)}</code></li>" for x in shown)
        if more:
            ev += f"<li class='sub'>+{more} more in findings.json</li>"
        param = f" <span class='param'>{e(f['param'])}</span>" if f["param"] else ""
        rows.append(f"""
<tr class="finding">
  <td class="id">{e(f['id'])}</td>
  <td><span class="sev sev-{e(f['severity'].lower())}">{e(f['severity'])}</span></td>
  <td><b>{e(f['vuln'])}</b><div class="sub">{e(f['cwe_name'])}</div></td>
  <td><code>{e(f['endpoint'])}</code>{param}</td>
  <td><a href="https://cwe.mitre.org/data/definitions/{e(cwe_num)}.html">{e(f['cwe'])}</a></td>
  <td>{e(f['owasp'])}</td>
  <td>{tools}{techniques}</td>
  <td><span class="conf conf-{e(f['confidence'])}">{e(f['confidence'])}</span></td>
  <td class="num">{f['hit_count']}</td>
</tr>
<tr class="evidence"><td></td><td colspan="8">
  <details><summary>Evidence ({len(f['evidence'])} unique line{'s' if len(f['evidence']) != 1 else ''})</summary>
  <ul>{ev}</ul></details>
</td></tr>""")
    if not rows:
        rows.append("<tr><td colspan='9' class='sub'>No findings this run.</td></tr>")

    tool_for_class = {cfg["legacy"][0]: cfg["label"] for cfg in TOOLS.values()}
    status_by_label = {s["tool"]: s["status"] for s in status}
    nd_rows = "".join(
        f"<tr><td>{e(n['vuln'])}</td><td>{e(n['cwe'])}</td><td>{e(n['owasp'])}</td>"
        f"<td>{e(tool_for_class.get(n['class'], '—'))}: "
        f"{e(status_by_label.get(tool_for_class.get(n['class']), '—'))}</td></tr>"
        for n in not_detected)
    nd_section = (f"""<h2>Not detected this run</h2>
<table><tr><th>Vulnerability</th><th>CWE</th><th>OWASP</th><th>Scanner status</th></tr>{nd_rows}</table>"""
                  if not_detected else "")

    st_rows = "".join(
        f"<tr><td>{e(s['tool'])}</td><td><code>{e(s['file'])}</code></td>"
        f"<td>{e(s['status'])}</td><td class='num'>{s['hits']}</td><td>{e(s['method'] or '—')}</td></tr>"
        for s in status)

    s = summary
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CYB331 — Juice Shop Findings</title>
<style>
 :root{{--bg:#0f1419;--panel:#161b22;--line:#30363d;--fg:#e6edf3;--muted:#8b949e;
       --high:#f85149;--med:#d29922;--low:#58a6ff;--ok:#3fb950}}
 *{{box-sizing:border-box}}
 body{{font-family:system-ui,-apple-system,Segoe UI,Arial,sans-serif;margin:0;padding:2rem;
      background:var(--bg);color:var(--fg);line-height:1.45}}
 main{{max-width:1200px;margin:0 auto}}
 h1{{font-size:1.5rem;margin:0}} h2{{font-size:1.1rem;margin:2rem 0 .5rem}}
 .sub{{color:var(--muted);font-size:.8rem}}
 .tiles{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:.75rem;margin:1.25rem 0}}
 .tile{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:.8rem 1rem}}
 .tile .big{{font-size:1.9rem;font-weight:700}} .tile .lbl{{color:var(--muted);font-size:.8rem}}
 .flow{{color:var(--muted)}} .flow b{{color:var(--fg)}}
 table{{border-collapse:collapse;width:100%;background:var(--panel);border:1px solid var(--line);border-radius:8px}}
 th,td{{padding:.5rem .6rem;text-align:left;font-size:.88rem;vertical-align:top}}
 th{{background:#1c2128;color:var(--muted);font-weight:600;border-bottom:1px solid var(--line)}}
 tr.finding td{{border-top:1px solid var(--line)}}
 tr.evidence td{{padding-top:0}}
 td.num{{text-align:right}} td.id{{color:var(--muted)}}
 code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.82rem;word-break:break-all}}
 a{{color:var(--low);white-space:nowrap}}
 .param{{background:#21262d;border-radius:4px;padding:0 .35rem;font-family:ui-monospace,monospace;font-size:.8rem}}
 .sev,.conf,.chip{{display:inline-block;border-radius:999px;padding:.05rem .55rem;font-size:.75rem;font-weight:700}}
 .sev-high,.sev-critical{{background:rgba(248,81,73,.15);color:var(--high)}}
 .sev-medium{{background:rgba(210,153,34,.15);color:var(--med)}}
 .sev-low,.sev-info{{background:rgba(88,166,255,.15);color:var(--low)}}
 .conf-confirmed{{color:var(--ok)}} .conf-likely{{color:var(--med)}} .conf-possible{{color:var(--muted)}}
 .chip{{background:#21262d;border:1px solid var(--line);font-weight:600;margin:0 .25rem .2rem 0}}
 details summary{{cursor:pointer;color:var(--muted);font-size:.8rem}}
 details ul{{margin:.4rem 0 .2rem;padding-left:1.1rem}} details li{{margin:.15rem 0;color:var(--muted)}}
 footer{{margin-top:2rem;color:var(--muted);font-size:.8rem}}
 @media print{{body{{background:#fff;color:#000}} .tile,table{{background:#fff}} th{{background:#eee}}
   details{{display:block}} details>*{{display:block}}}}
</style></head>
<body><main>
<h1>CYB331 — OWASP Juice Shop: scan &rarr; triage</h1>
<div class="sub">Local Juice Shop instance only · generated {e(s['generated'])}</div>

<div class="tiles">
  <div class="tile"><div class="big">{s['unique_findings']}</div><div class="lbl">unique findings</div></div>
  <div class="tile"><div class="big">{s['classes_detected']}/{s['classes_total']}</div><div class="lbl">vulnerability classes detected</div></div>
  <div class="tile"><div class="big">{s['raw_hits']}</div><div class="lbl">raw scanner hits</div></div>
  <div class="tile"><div class="big">{s['tools_run']}/{s['tools_total']}</div><div class="lbl">scanners run</div></div>
</div>
<p class="flow"><b>{s['raw_hits']}</b> raw hit{'' if s['raw_hits'] == 1 else 's'} de-duplicated into
<b>{s['unique_findings']}</b> unique finding{'' if s['unique_findings'] == 1 else 's'},
keyed on (vulnerability class, endpoint, parameter).</p>

<h2>Findings</h2>
<table>
<tr><th>#</th><th>Severity</th><th>Vulnerability</th><th>Location</th><th>CWE</th>
<th>OWASP Top 10</th><th>Found by</th><th>Confidence</th><th>Hits</th></tr>
{''.join(rows)}
</table>

{nd_section}

<h2>Scanner status</h2>
<table><tr><th>Scanner</th><th>Output file</th><th>Status</th><th>Raw hits</th><th>Parsed by</th></tr>{st_rows}</table>

<footer>Generated by pipeline/triage.py from results/*.txt. Confidence: <b>confirmed</b> = tool
exploited/verified it; <b>likely</b> = strong unverified signal; <b>possible</b> = weak signal.
Full raw hits are in results/findings.json.</footer>
</main></body></html>
"""


if __name__ == "__main__":
    main()