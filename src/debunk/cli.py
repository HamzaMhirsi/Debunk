"""``debunk`` command-line interface.

    debunk sync [--full] [--source osv kev epss nvd] [--nvd-since 2025-01-01]
    debunk scan PATH [--json] [--fail-on high]
    debunk sbom PATH [-o bom.cdx.json]
    debunk fix PATH --vuln GHSA-xxxx [--no-ai] [--apply]
    debunk serve [--host 127.0.0.1] [--port 7878] [--open]
"""

from __future__ import annotations

import argparse
import json
import logging
import sys

from . import __version__, db, scan

SEV_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
COLORS = {"CRITICAL": "\033[91m", "HIGH": "\033[33m", "MEDIUM": "\033[93m", "LOW": "\033[92m"}
RESET = "\033[0m"


def _c(sev: str) -> str:
    if not sys.stdout.isatty():
        return sev
    return f"{COLORS.get(sev, '')}{sev}{RESET}"


def cmd_sync(a) -> int:
    from .feeds import runner

    runner.run(a.source or None, force_full=a.full, nvd_since=a.nvd_since, progress=lambda m: print(m, flush=True))
    return 1 if runner.error else 0


def cmd_scan(a) -> int:
    p = scan.ensure_project(a.path, a.name)
    if db.one("SELECT COUNT(*) n FROM vulns")["n"] == 0:
        print("The vulnerability database is empty — run `debunk sync` first.", file=sys.stderr)
        return 2
    from .sbom import scan_tree

    summary = scan.scan_project(p["id"], components=scan_tree(p["path"], a.exclude))
    findings = db.rows("SELECT * FROM findings WHERE project_id=? AND status='open' ORDER BY priority DESC",
                       (p["id"],))
    if a.json:
        print(json.dumps({"summary": summary, "findings": findings}, indent=2, default=str))
    else:
        print(f"{p['name']}: {summary['components']} components, {summary['open']} open findings "
              f"({summary['kev']} known-exploited, {summary['fixable']} with a fix available)")
        if summary.get("unpinned"):
            print(f"{summary['unpinned']} unpinned dependencies were skipped — pin them or commit a lockfile.")
        print()
        for f in findings:
            cves = ",".join(json.loads(f["cve_ids"] or "[]")) or "-"
            fix_s = f"→ {f['fixed_version']}" if f["fixed_version"] else "no fix yet"
            kev = " KEV" if f["kev"] else ""
            print(f"  [{f['id']:>4}] {_c(f['severity'] or 'UNKNOWN'):<10} {f['priority']:>5}{kev}  "
                  f"{f['ecosystem']}:{f['package']}@{f['version'] or '(range)'} {fix_s}  {f['vuln_id']} ({cves})")
        print("\nFix one with:  debunk fix PATH --finding <id>   or open the dashboard: debunk serve")
    if a.fail_on:
        threshold = SEV_ORDER.index(a.fail_on.upper())
        if any(SEV_ORDER.index(f["severity"]) >= threshold for f in findings if f["severity"] in SEV_ORDER):
            return 1
    return 0


def cmd_sbom(a) -> int:
    from .sbom import scan_tree, to_cyclonedx

    p = scan.ensure_project(a.path)
    scan.scan_project(p["id"], components=scan_tree(p["path"], a.exclude))
    bom = to_cyclonedx(p["name"], db.rows("SELECT * FROM components WHERE project_id=?", (p["id"],)),
                       db.rows("SELECT * FROM findings WHERE project_id=?", (p["id"],)), __version__)
    text = json.dumps(bom, indent=2)
    if a.output:
        with open(a.output, "w") as fh:
            fh.write(text)
        print(f"wrote {a.output}: {len(bom['components'])} components, {len(bom['vulnerabilities'])} vulnerabilities")
    else:
        print(text)
    return 0


def cmd_fix(a) -> int:
    from . import fix

    p = scan.ensure_project(a.path)
    if a.finding:
        f = db.one("SELECT * FROM findings WHERE id=? AND project_id=?", (a.finding, p["id"]))
    else:
        f = db.one("SELECT * FROM findings WHERE project_id=? AND (vuln_id=? OR cve_ids LIKE ?) AND status='open' "
                   "ORDER BY priority DESC", (p["id"], a.vuln, f'%"{(a.vuln or "").upper()}"%'))
    if not f:
        print("finding not found — run `debunk scan` first", file=sys.stderr)
        return 2
    if a.show_payload:
        print(fix.build_payload(f["id"])["user"])
        return 0
    fx = fix.propose_fix(f["id"], use_ai=not a.no_ai)
    print(fx["diff"] or "(no file changes)")
    exp = fx["explanation"]
    if exp.get("assessment"):
        print(f"\nAssessment: {exp['assessment']}")
    for n in exp.get("notes") or []:
        print(f"note: {n}")
    for cmd in fx["commands"]:
        print(f"then run: {cmd}")
    if a.apply:
        res = fix.apply_fix(fx["id"])
        print(f"\napplied to {', '.join(res['applied'])} (backup: {res['backup']})")
    else:
        print(f"\nfix #{fx['id']} proposed. Re-run with --apply, or review it in the dashboard.")
    return 0


def cmd_serve(a) -> int:
    from .api import run

    run(a.host, a.port, a.open)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="debunk", description="Local CVE database, SBOM scanner and BYOK AI fixer.")
    ap.add_argument("--version", action="version", version=f"debunk {__version__}")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sync", help="download / update the vulnerability database")
    s.add_argument("--source", nargs="*", choices=["osv", "kev", "epss", "nvd"])
    s.add_argument("--full", action="store_true", help="re-download full OSV archives")
    s.add_argument("--nvd-since", help="ISO date to start the NVD pull from")
    s.set_defaults(func=cmd_sync)

    s = sub.add_parser("scan", help="build the SBOM of a folder and match it against the DB")
    s.add_argument("path")
    s.add_argument("--name")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="exit 1 at/above severity (CI)")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip folders/files matching this root-relative glob (repeatable), e.g. examples or tests/*")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("sbom", help="write a CycloneDX 1.5 SBOM (with vulnerabilities) for a folder")
    s.add_argument("path")
    s.add_argument("-o", "--output")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip folders/files matching this root-relative glob (repeatable), e.g. examples or tests/*")
    s.set_defaults(func=cmd_sbom)

    s = sub.add_parser("fix", help="propose (and optionally apply) a fix for one finding")
    s.add_argument("path")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--finding", type=int)
    g.add_argument("--vuln", help="GHSA/PYSEC/CVE id")
    s.add_argument("--no-ai", action="store_true", help="only the deterministic version bump")
    s.add_argument("--show-payload", action="store_true", help="print what would be sent to the LLM and exit")
    s.add_argument("--apply", action="store_true")
    s.set_defaults(func=cmd_fix)

    s = sub.add_parser("serve", help="run the local dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=7878)
    s.add_argument("--open", action="store_true", help="open the browser")
    s.set_defaults(func=cmd_serve)

    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO if a.verbose else logging.WARNING, format="%(message)s")
    try:
        return a.func(a)
    except (ValueError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
