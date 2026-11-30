"""run_playwright.py — XSS check for local Juice Shop (DOM XSS in the search bar).

Loads /#/search?q=<payload> in headless Chromium. The payload calls
alert(<unique marker>); the finding is only "confirmed" if that exact alert
fires, i.e. the browser really ran the injected JavaScript.

    python3 scanners/run_playwright.py [base_url]    # default http://localhost:3000
"""
import json
import sys
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4
from playwright.sync_api import sync_playwright

BASE_URL = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000").rstrip("/")
ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "results" / "playwright.json"
MARKER = f"CYB331TEST-{uuid4().hex}"
TEST_INPUT = f'<iframe src="javascript:alert(`{MARKER}`)">'
findings = []
execution_events = []


def handle_dialog(dialog):
    execution_events.append(dialog.message)
    dialog.dismiss()


OUTPUT.parent.mkdir(parents=True, exist_ok=True)

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    try:
        page = browser.new_page()
        page.on("dialog", handle_dialog)

        page.evaluate(
            "(marker) => window.alert(marker)",
            MARKER
        )

        assert MARKER in execution_events
        print("[+] Execution detector working")

        execution_events.clear()

        target = f"{BASE_URL}/#/search?q={quote(TEST_INPUT)}"
        print(f"[*] Testing {target}")
        page.goto(target)
        page.wait_for_timeout(3000)

        reflected = MARKER in page.locator("body").inner_text()
        interpreted_html = page.locator("b").filter(
            has_text=MARKER
        ).count() > 0
        
        verified = any(
            event == MARKER
            for event in execution_events
        )

        print(f"[*] Input reflected: {reflected}")
        print(f"[*] HTML interpreted: {interpreted_html}")
        print(f"[*] JavaScript execution verified: {verified}")
        if verified or interpreted_html:
            evidence = (
                "Matching JavaScript dialog observed"
                if verified else "User input interpreted as HTML"
            )
            findings.append({
                "tool": "playwright",
                "type": "DOM-based XSS" if verified else "Potential DOM-based XSS",
                "cwe": "CWE-79",
                "url": target,
                "parameter": "q",
                "confidence": "confirmed" if verified else "potential",
                "verified": verified,
                "evidence": evidence,
            })
            print(f"[+] {evidence}")
        elif reflected:
            print("[*] Input reflected as text")
        else:
            print("[-] No input reflection detected")

        page.screenshot(path=str(ROOT / "results" / "playwright.png"))
    finally:
        browser.close()

with OUTPUT.open("w") as f:
    json.dump(findings, f, indent=4)

print(f"[*] Findings: {len(findings)}")
print(f"[*] Results saved to {OUTPUT}")
