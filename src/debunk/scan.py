"""Project scan pipeline: source tree → SBOM → matches → prioritised findings."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import db
from .matching import Component, match_component, priority
from .sbom import scan_tree
from .sbom.parsers import floor_version


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def ensure_project(path: str, name: Optional[str] = None) -> dict:
    p = Path(path).expanduser().resolve()
    if not p.is_dir():
        raise ValueError(f"not a directory: {p}")
    existing = db.one("SELECT * FROM projects WHERE path = ?", (str(p),))
    if existing:
        return existing
    with db.tx() as conn:
        conn.execute("INSERT INTO projects(name, path) VALUES (?, ?)", (name or p.name, str(p)))
    return db.one("SELECT * FROM projects WHERE path = ?", (str(p),))


def scan_project(project_id: int, components: Optional[list[Component]] = None) -> dict:
    project = db.one("SELECT * FROM projects WHERE id = ?", (project_id,))
    if not project:
        raise ValueError("project not found")
    comps = components if components is not None else scan_tree(project["path"])
    vuln_count = db.one("SELECT COUNT(*) AS n FROM vulns")["n"]

    conn = db.get()
    seen: set[tuple] = set()
    with db.tx(conn):
        conn.execute("DELETE FROM components WHERE project_id = ?", (project_id,))
        for c in comps:
            conn.execute(
                "INSERT INTO components(project_id, ecosystem, name, version, constraint_, purl, manifest, direct) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (project_id, c.ecosystem, c.name, c.version, c.constraint, c.purl, c.manifest, int(c.direct)),
            )
        unpinned = 0
        for c in comps:
            probe = c
            ranged = False
            if not c.version:
                floor = floor_version(c.constraint or "")
                if not floor:
                    # No version and no usable range: matching would flag every advisory the
                    # package ever had. Report it as unpinned instead of as noise.
                    unpinned += 1
                    continue
                probe = Component(**{**c.__dict__, "version": floor})
                ranged = True
            for m in _dedupe(match_component(probe)):
                confidence = "likely" if (ranged and m.confidence == "confirmed") else m.confidence
                v = db.one("SELECT severity, cvss_score FROM vulns WHERE id = ?", (m.vuln_id,)) or {}
                cves = m.cves
                sig = _signals(cves)
                cvss = v.get("cvss_score") or sig["cvss"]
                prio = priority(cvss, v.get("severity"), sig["kev"], sig["epss"], confidence)
                key = (m.vuln_id, c.name, c.version or "")
                seen.add(key)
                conn.execute(
                    "INSERT INTO findings(project_id, vuln_id, cve_ids, ecosystem, package, version, fixed_version, "
                    "manifest, confidence, severity, cvss_score, kev, epss, priority, last_seen) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(project_id, vuln_id, package, version) DO UPDATE SET "
                    "cve_ids=excluded.cve_ids, fixed_version=excluded.fixed_version, manifest=excluded.manifest, "
                    "confidence=excluded.confidence, severity=excluded.severity, cvss_score=excluded.cvss_score, "
                    "kev=excluded.kev, epss=excluded.epss, priority=excluded.priority, last_seen=excluded.last_seen, "
                    "status=CASE WHEN findings.status='fixed' THEN 'open' ELSE findings.status END",
                    (project_id, m.vuln_id, json.dumps(cves), c.ecosystem, c.name, c.version or "",
                     m.fixed_version, c.manifest, confidence, v.get("severity"), cvss, int(sig["kev"]),
                     sig["epss"], prio, _now()),
                )
        # Findings that disappeared since the last scan were fixed.
        for f in db.rows("SELECT id, vuln_id, package, version FROM findings WHERE project_id=? AND status='open'",
                         (project_id,)):
            if (f["vuln_id"], f["package"], f["version"] or "") not in seen:
                conn.execute("UPDATE findings SET status='fixed' WHERE id=?", (f["id"],))
        conn.execute("UPDATE projects SET last_scan=? WHERE id=?", (_now(), project_id))

    summary = project_summary(project_id)
    summary["components"] = len(comps)
    summary["unpinned"] = unpinned
    summary["db_advisories"] = vuln_count
    return summary


_SOURCE_RANK = ("GHSA-", "CVE-", "PYSEC-", "GO-", "RUSTSEC-")


def _dedupe(matches: list) -> list:
    """GHSA, PYSEC and friends often describe the same CVE. Keep one per CVE,
    preferring GitHub advisories (richest ranges and severity data)."""
    def rank(m) -> int:
        return next((i for i, pre in enumerate(_SOURCE_RANK) if m.vuln_id.startswith(pre)), len(_SOURCE_RANK))

    for m in matches:
        m.cves = [r["cve_id"] for r in db.rows("SELECT cve_id FROM aliases WHERE vuln_id = ?", (m.vuln_id,))]
    kept, covered = [], set()
    for m in sorted(matches, key=lambda m: (rank(m), m.vuln_id)):
        ids = set(m.cves) | {m.vuln_id}
        aliases = set(db.jload((db.one("SELECT aliases FROM vulns WHERE id=?", (m.vuln_id,)) or {}).get("aliases"), []))
        if ids & covered or aliases & covered:
            continue
        covered |= ids | aliases
        kept.append(m)
    return kept


def _signals(cves: list[str]) -> dict:
    if not cves:
        return {"kev": False, "epss": None, "cvss": None}
    marks = ",".join("?" * len(cves))
    r = db.one(f"SELECT MAX(kev) AS kev, MAX(epss) AS epss, MAX(cvss_score) AS cvss FROM cves WHERE id IN ({marks})",
               tuple(cves)) or {}
    return {"kev": bool(r.get("kev")), "epss": r.get("epss"), "cvss": r.get("cvss")}


def project_summary(project_id: int) -> dict:
    rows = db.rows(
        "SELECT severity, COUNT(*) AS n FROM findings WHERE project_id=? AND status='open' GROUP BY severity",
        (project_id,))
    by_sev = {r["severity"] or "UNKNOWN": r["n"] for r in rows}
    kev = db.one("SELECT COUNT(*) AS n FROM findings WHERE project_id=? AND status='open' AND kev=1",
                 (project_id,))["n"]
    fixable = db.one("SELECT COUNT(*) AS n FROM findings WHERE project_id=? AND status='open' "
                     "AND fixed_version IS NOT NULL", (project_id,))["n"]
    return {"open": sum(by_sev.values()), "by_severity": by_sev, "kev": kev, "fixable": fixable}
