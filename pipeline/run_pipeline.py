#!/usr/bin/env python3
"""
run_pipeline.py — scan -> triage for local OWASP Juice Shop (Track B).

Runs the three scanners (sqlmap, Playwright, fuxploider) against a LOCAL Juice Shop
instance, saves their raw output under results/, then runs the triage step to
produce a ranked findings report.

HARD GUARD: every URL handed to a scanner (the --base URL and any --upload
override) must point at a local instance: localhost, 127.0.0.0/8, ::1, an
RFC1918 private address (10/8, 172.16/12, 192.168/16) or an IPv6 ULA (fc00::/7).
The assignment forbids scanning any shared or public Juice Shop, and this
script refuses to run against anything else. There is deliberately no flag to
override it.

Usage:
    python3 pipeline/run_pipeline.py                         # http://localhost:3000
    python3 pipeline/run_pipeline.py --base http://127.0.0.1:3000
    python3 pipeline/run_pipeline.py --only sqlmap           # dev: one scanner
    python3 pipeline/run_pipeline.py --only sqlmap playwright # dev: several
    python3 pipeline/run_pipeline.py --skip fuxploider       # dev: all but one
    python3 pipeline/run_pipeline.py --triage-only           # dev: re-triage existing results
    python3 pipeline/run_pipeline.py --dry-run               # show what would run, run nothing
    python3 pipeline/run_pipeline.py --timeout 600           # per-scanner limit in seconds (0 = none)

Scanner scripts (scanners/run_<tool>.sh) are called as `bash <script> <url>`
from the project root, with no stdin (they must be non-interactive, e.g.
sqlmap --batch). Exit code 2 means "tool not installed". Each script's console
output is also saved to results/logs/<tool>.log.

Exit status: 0 if every selected scanner and triage succeeded (a scanner that
isn't installed only warns), 1 if any scanner failed / timed out / is missing
or triage failed, 130 if interrupted with Ctrl-C.
"""
import argparse
import ipaddress
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

ROOT = Path(__file__).resolve().parent.parent
SCANNERS_DIR = ROOT / "scanners"
RESULTS = ROOT / "results"
LOGS = RESULTS / "logs"
PREVIOUS = RESULTS / "previous"
TRIAGE = ROOT / "pipeline" / "triage.py"

RC_NOT_INSTALLED = 2          # convention used by scanners/run_*.sh
DEFAULT_TIMEOUT = 20 * 60     # seconds per scanner

# Order here is the order they run in.
SCANNERS = {
    "sqlmap":     {"script": "run_sqlmap.sh",     "output": "sqlmap.txt"},
    "playwright": {"script": "run_playwright.sh", "output": "playwright.txt"},
    "fuxploider": {"script": "run_fuxploider.sh", "output": "fuxploider.txt"},
}

# Explicit allowlist. Not ipaddress' is_private, which also accepts 0.0.0.0,
# link-local, documentation and reserved ranges (and, on older Python
# versions, IPv4-mapped IPv6 forms of public addresses like ::ffff:8.8.8.8).
LOCAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "::1/128",                          # loopback
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",   # RFC1918
    "fc00::/7",                                        # IPv6 unique local
)]


# --------------------------------------------------------------------------
# Local-only guard
# --------------------------------------------------------------------------
def check_local_url(url, what="target"):
    """Refuse anything that isn't a plain http(s) URL to a local host.

    Returns a canonical URL rebuilt from the parsed parts
    (scheme://host[:port][/path], no trailing slash). That canonical string,
    not the raw input, is what gets passed to the scanners, so a scanner can't
    interpret the URL differently from how it was checked here.
    """
    def refuse(reason):
        raise SystemExit(
            f"refusing {what} {url!r}: {reason}.\n"
            "Only your own local Juice Shop may be scanned: localhost, 127.0.0.0/8, "
            "::1, a private 10.x / 172.16-31.x / 192.168.x address, or an IPv6 ULA.")

    if any(c.isspace() or ord(c) < 32 for c in url) or "\\" in url:
        refuse("it contains whitespace, control characters or backslashes")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        refuse("it must start with http:// or https://")
    if "@" in parts.netloc:
        refuse("it must not contain user@ credentials")
    if parts.query or parts.fragment:
        refuse("it must not contain a ?query or #fragment")
    try:
        port = parts.port
    except ValueError:
        refuse("its port is invalid")
    host = (parts.hostname or "").lower()
    if not host:
        refuse("it has no host")

    if host != "localhost":
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            refuse(f"'{host}' is a hostname; only 'localhost' or a literal IP "
                   "address can be verified as local")
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if ip.is_unspecified:
            refuse(f"{ip} is a listen address, not a target (use 127.0.0.1)")
        if not any(ip.version == net.version and ip in net for net in LOCAL_NETWORKS):
            refuse(f"{ip} is not a loopback or private address")

    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc += f":{port}"
    return f"{parts.scheme}://{netloc}{parts.path.rstrip('/')}"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None   # don't follow a redirect off to some other host


def preflight(base, timeout=5.0):
    """Return None if something answers HTTP at `base`, else an error string.
    Bypasses any HTTP(S)_PROXY env vars and never follows redirects."""
    opener = build_opener(ProxyHandler({}), _NoRedirect)
    try:
        opener.open(base + "/", timeout=timeout).close()
    except HTTPError:
        return None   # got an HTTP status back, so the server is up
    except (URLError, OSError) as e:
        return str(getattr(e, "reason", e))
    return None


# --------------------------------------------------------------------------
# Running one scanner
# --------------------------------------------------------------------------
def _pump(src, log):
    """Copy the scanner's output to the console and its log file as it arrives.
    Reads raw chunks, not lines, so prompts without a newline still show."""
    fd = src.fileno()
    while True:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        log.write(chunk)


def _kill(proc):
    """Stop the scanner AND anything it spawned (bash -> sqlmap -> ...)."""
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
        proc.wait()
    except ProcessLookupError:
        pass


def set_aside_old_output(cfg):
    """Move last run's output out of the way so a scanner that fails or is
    skipped can't leave stale findings in this run's report."""
    out = RESULTS / cfg["output"]
    if out.exists():
        PREVIOUS.mkdir(parents=True, exist_ok=True)
        out.replace(PREVIOUS / cfg["output"])


def run_scanner(name, cfg, target, timeout):
    """Run one scanner script. Returns a result dict; never raises except on
    KeyboardInterrupt (after stopping the scanner)."""
    script = SCANNERS_DIR / cfg["script"]
    result = {"scanner": name, "state": "", "rc": None, "seconds": 0.0, "detail": ""}
    print(f"\n{'=' * 60}\n>>> {name}: bash scanners/{cfg['script']} {target}\n{'=' * 60}", flush=True)

    if not script.is_file():
        result.update(state="missing", detail=f"scanners/{cfg['script']} not found")
        return result

    set_aside_old_output(cfg)
    LOGS.mkdir(parents=True, exist_ok=True)
    log_path = LOGS / f"{name}.log"
    start = time.monotonic()
    with open(log_path, "wb") as log:
        try:
            proc = subprocess.Popen(
                ["bash", str(script), target], cwd=ROOT,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                start_new_session=True)   # own process group, so _kill gets children too
        except OSError as e:
            result.update(state="failed", detail=f"could not start bash: {e}")
            return result

        pump = threading.Thread(target=_pump, args=(proc.stdout, log), daemon=True)
        pump.start()
        try:
            rc = proc.wait(timeout=timeout or None)
        except subprocess.TimeoutExpired:
            _kill(proc)
            rc = None
            result.update(state="timeout", detail=f"stopped after {timeout}s")
        except KeyboardInterrupt:
            _kill(proc)
            pump.join(timeout=2)
            result.update(state="interrupted", seconds=time.monotonic() - start)
            raise ScannerInterrupted(result)
        pump.join(timeout=5)

    result["seconds"] = time.monotonic() - start
    result["rc"] = rc
    output = RESULTS / cfg["output"]
    if result["state"] == "timeout":
        pass
    elif rc == RC_NOT_INSTALLED:
        result.update(state="skipped", detail="tool not installed (see README)")
    elif rc != 0:
        result.update(state="failed", detail=f"exit code {rc}, see results/logs/{name}.log")
    elif not output.exists() or output.stat().st_size == 0:
        result.update(state="no output",
                      detail=f"exited 0 but wrote no results/{cfg['output']}")
    else:
        result.update(state="ok")
    return result


class ScannerInterrupted(Exception):
    def __init__(self, result):
        super().__init__(result["scanner"])
        self.result = result


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def parse_args():
    ap = argparse.ArgumentParser(
        description="Scan a LOCAL Juice Shop with sqlmap/Playwright/fuxploider, then triage.")
    ap.add_argument("--base", default="http://localhost:3000",
                    help="local Juice Shop base URL (default: %(default)s)")
    ap.add_argument("--upload", default=None,
                    help="override fuxploider upload URL (default: <base>/file-upload); "
                         "must also be local")
    pick = ap.add_mutually_exclusive_group()
    pick.add_argument("--only", nargs="+", choices=list(SCANNERS), metavar="SCANNER",
                      help=f"dev: run only these scanners ({', '.join(SCANNERS)})")
    pick.add_argument("--skip", nargs="+", choices=list(SCANNERS), metavar="SCANNER",
                      help="dev: run every scanner except these")
    pick.add_argument("--triage-only", action="store_true",
                      help="dev: don't scan, just re-run triage on existing results/")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                    help="per-scanner time limit in seconds, 0 = none (default: %(default)s)")
    ap.add_argument("--skip-preflight", action="store_true",
                    help="don't check that Juice Shop answers before scanning")
    ap.add_argument("--dry-run", action="store_true",
                    help="validate targets and print the plan without running anything")
    args = ap.parse_args()
    if args.timeout < 0:
        ap.error("--timeout must be >= 0")
    return args


def run_triage():
    print(f"\n{'=' * 60}\n>>> triage\n{'=' * 60}", flush=True)
    if not TRIAGE.is_file():
        print(f"[pipeline] ERROR: {TRIAGE.relative_to(ROOT)} not found")
        return False
    rc = subprocess.run([sys.executable, str(TRIAGE)], cwd=ROOT).returncode
    if rc != 0:
        print(f"[pipeline] ERROR: triage exited with code {rc}")
    return rc == 0


def print_summary(results):
    print(f"\n{'=' * 60}\n>>> scanner summary\n{'=' * 60}")
    for r in results:
        secs = f"{r['seconds']:.0f}s" if r["seconds"] else ""
        print(f"  {r['scanner']:<12}{r['state'].upper():<13}{secs:>6}  {r['detail']}")


def main():
    args = parse_args()

    if args.triage_only:
        sys.exit(0 if run_triage() else 1)

    # --- guard: validate EVERY URL a scanner will receive -----------------
    base = check_local_url(args.base, "--base URL")
    upload = (check_local_url(args.upload, "--upload URL") if args.upload
              else f"{base}/file-upload")

    selected = [n for n in SCANNERS
                if (not args.only or n in args.only) and (not args.skip or n not in args.skip)]
    targets = {"sqlmap": base, "playwright": base, "fuxploider": upload}
    if args.upload and "fuxploider" not in selected:
        print("[pipeline] note: --upload is ignored because fuxploider isn't selected")

    print(f"[pipeline] target: {base}   scanners: {', '.join(selected)}   "
          f"timeout: {args.timeout or 'none'}{'s' if args.timeout else ''}")

    # With --only/--skip, older results from unselected scanners stay in the report.
    for name in SCANNERS:
        out = RESULTS / SCANNERS[name]["output"]
        if name not in selected and out.exists():
            when = datetime.fromtimestamp(out.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
            print(f"[pipeline] note: {name} not run; its results from {when} "
                  "will still be included in the report")

    if args.dry_run:
        for name in selected:
            print(f"  would run: bash scanners/{SCANNERS[name]['script']} {targets[name]}")
        print("  would run: triage")
        return

    if not args.skip_preflight:
        err = preflight(base)
        if err:
            raise SystemExit(f"[pipeline] Juice Shop isn't answering at {base} ({err}).\n"
                             "Is the container running? (or pass --skip-preflight)")

    RESULTS.mkdir(exist_ok=True)
    results, interrupted = [], False
    for name in selected:
        try:
            results.append(run_scanner(name, SCANNERS[name], targets[name], args.timeout))
        except ScannerInterrupted as e:
            results.append(e.result)
            interrupted = True
            for rest in selected[selected.index(name) + 1:]:
                results.append({"scanner": rest, "state": "not run", "rc": None,
                                "seconds": 0.0, "detail": "pipeline interrupted"})
            print("\n[pipeline] interrupted, stopped the current scanner and skipping the rest; "
                  "triaging what we have (Ctrl-C again to abort)")
            break

    print_summary(results)
    triage_ok = run_triage()

    bad = [r["scanner"] for r in results if r["state"] in ("failed", "timeout", "missing", "no output")]
    if interrupted:
        sys.exit(130)
    if bad or not triage_ok:
        print(f"\n[pipeline] finished WITH PROBLEMS: "
              f"{', '.join(bad) or ''}{' triage' if not triage_ok else ''}".rstrip())
        sys.exit(1)
    print("\n[pipeline] done — see results/report.html and results/findings.json")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[pipeline] aborted")
        sys.exit(130)