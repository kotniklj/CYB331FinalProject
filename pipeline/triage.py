#!/usr/bin/env python3

"""
triage.py — parse scanner output into ranked, deduplicated findings.

Reads SQLMap and Fuxploider text output and Playwright JSON output.
Generates findings.json and report.html.
"""

import json
import re
from pathlib import Path
from html import escape

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"

SEV_ORDER = {
    "High": 0,
    "Medium": 1,
    "Low": 2,
    "None": 3,
}

DETECTORS = {
    "sqlmap": {
        "signals": [
            r"sqlmap identified the following injection point",
            r"identified the following injection",
            r"is vulnerable",
        ],
        "vuln": "SQL Injection",
        "tool": "sqlmap",
        "endpoint": "/rest/user/login (email)",
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "severity": "High",
    },
    "playwright": {
        "signals": [],
        "vuln": "Cross-Site Scripting",
        "tool": "Playwright",
        "endpoint": "/#/search (q)",
        "cwe": "CWE-79",
        "owasp": "A03:2021 Injection",
        "severity": "Medium",
    },
    "fuxploider": {
        "signals": [
            r"found valid",
            r"successfully uploaded",
            r"accepted extension",
            r"valid extension",
        ],
        "vuln": "Unrestricted File Upload",
        "tool": "fuxploider",
        "endpoint": "/file-upload",
        "cwe": "CWE-434",
        "owasp": "A04:2021 Insecure Design",
        "severity": "High",
    },
}


def _blank(meta):
    return {
        "vuln": meta["vuln"],
        "tool": meta["tool"],
        "endpoint": meta["endpoint"],
        "cwe": meta["cwe"],
        "owasp": meta["owasp"],
        "severity": "None",
        "detected": False,
        "evidence": "",
    }


def scan_output(tool: str, meta: dict):

    # Playwright JSON parsing
    if tool == "playwright":
        f = RES / "playwright.json"
        if not f.exists():
            return {**_blank(meta), "status": "not run"}
        try:
            data = json.loads(f.read_text())
        except (OSError, ValueError):
            return {**_blank(meta), "status": "invalid output"}
        if not isinstance(data, list) or any(not isinstance(x, dict) for x in data):
            return {**_blank(meta), "status": "invalid output"}
        if not data:
            return {**_blank(meta), "status": "no finding"}
        # Prefer verified evidence if multiple findings exist.
        finding = next((x for x in data if x.get("verified") is True), data[0])
        verified = finding.get("verified") is True
        return {
            **_blank(meta),
            "severity": meta["severity"],
            "detected": verified,
            "verified": verified,
            "confidence": finding.get("confidence", "unknown"),
            "status": "detected" if verified else "potential",
            "evidence": finding.get("evidence", ""),
            "url": finding.get("url", ""),
            "parameter": finding.get("parameter", ""),
        }

    # SQLMap and Fuxploider text parsing
    f = RES / f"{tool}.txt"

    if not f.exists():
        return {**_blank(meta), "status": "not run"}

    text = f.read_text(errors="ignore")

    if not text.strip():
        return {**_blank(meta), "status": "empty output"}

    # Do not count Fuxploider's help menu as a scan
    if tool == "fuxploider" and "usage: fuxploider.py" in text:
        return {**_blank(meta), "status": "not run"}

    # Check for execution errors
    if "Traceback (most recent call last)" in text:
        return {**_blank(meta), "status": "scan failed"}

    # Search scanner output for vulnerability evidence
    for sig in meta["signals"]:
        m = re.search(sig, text, re.IGNORECASE)

        if m:
            line = next(
                (
                    l.strip()
                    for l in text.splitlines()
                    if re.search(sig, l, re.IGNORECASE)
                ),
                m.group(0),
            )

            return {
                **_blank(meta),
                "severity": meta["severity"],
                "detected": True,
                "status": "detected",
                "evidence": line[:160],
            }

    return {**_blank(meta), "status": "no finding"}


def class_counts(findings):
    confirmed = {f["cwe"] for f in findings if f["detected"]}
    potential = {f["cwe"] for f in findings if f["status"] == "potential"}
    return len(confirmed), len(potential - confirmed)


def main():
    RES.mkdir(exist_ok=True)

    findings = [
        scan_output(tool, meta)
        for tool, meta in DETECTORS.items()
    ]

    # Rank detected vulnerabilities by severity
    findings.sort(
        key=lambda x: (
            0 if x["detected"] else 1 if x["status"] == "potential" else 2,
            SEV_ORDER.get(x["severity"], 9),
        )
    )

    # Generate JSON and HTML reports
    (RES / "findings.json").write_text(
        json.dumps(findings, indent=2)
    )

    write_report(findings)

    detected, potential = class_counts(findings)

    # Print terminal summary
    print(
        f"\n{'VULN CLASS':<28}"
        f"{'TOOL':<14}"
        f"{'SEVERITY':<12}"
        f"{'STATUS'}"
    )

    print("-" * 75)

    for f in findings:
        mark = "FOUND" if f["detected"] else f["status"]

        print(
            f"{f['vuln']:<28}"
            f"{f['tool']:<14}"
            f"{f['severity']:<12}"
            f"{mark}"
        )

    print("-" * 75)

    print(f"Additional potential classes: {potential}")
    print(
        f"{detected}/3 vulnerability classes detected"
        " -> results/report.html"
    )


def write_report(findings):
    rows = ""

    for f in findings:
        if f["detected"]:
            badge = "#3fb950"
        elif f["status"] == "potential":
            badge = "#eab308"
        else:
            badge = "#8b949e"

        status = (
            "DETECTED"
            if f["detected"]
            else f.get("status", "—")
        )

        rows += (
            f"<tr>"
            f"<td><b>{escape(str(f['vuln']))}</b></td>"
            f"<td>{escape(str(f['tool']))}</td>"
            f"<td>{escape(str(f['endpoint']))}</td>"
            f"<td>{escape(str(f['cwe']))}</td>"
            f"<td>{escape(str(f['owasp']))}</td>"
            f"<td>{escape(str(f['severity']))}</td>"
            f"<td style='color:{badge};font-weight:700'>"
            f"{escape(str(status))}</td>"
            f"</tr>"
            f"<tr>"
            f"<td colspan='7' "
            f"style='color:#8b949e;font-size:.85em'>"
            f"{escape(str(f.get('evidence', '') or ''))}"
            f"</td>"
            f"</tr>"
        )

    detected, potential = class_counts(findings)

    html = f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>CYB331 — Juice Shop Findings</title>

<style>
body {{
    font-family: system-ui, Arial, sans-serif;
    margin: 2rem;
    background: #0f1419;
    color: #e6edf3;
}}

h1 {{
    font-size: 1.4rem;
}}

table {{
    border-collapse: collapse;
    width: 100%;
    margin-top: 1rem;
}}

th, td {{
    border: 1px solid #30363d;
    padding: .45rem .6rem;
    text-align: left;
    font-size: .9em;
    overflow-wrap: anywhere;
}}

th {{
    background: #161b22;
}}

.rate {{
    font-size: 2rem;
    font-weight: 700;
    color: #3fb950;
}}
</style>

</head>
<body>

<h1>CYB331 — OWASP Juice Shop: scan &rarr; triage</h1>

<p>
    Classes detected:
    <span class="rate">{detected}/3</span>
</p>

<p>Additional potential classes: {potential}</p>

<table>
<tr>
    <th>Vulnerability</th>
    <th>Tool</th>
    <th>Endpoint</th>
    <th>CWE</th>
    <th>OWASP</th>
    <th>Severity</th>
    <th>Status</th>
</tr>

{rows}

</table>

<p style="color:#8b949e">
    Generated by pipeline/triage.py from scanner TXT and JSON results.
    Local Juice Shop instance only.
</p>

</body>
</html>
"""

    (RES / "report.html").write_text(html)


if __name__ == "__main__":
    main()