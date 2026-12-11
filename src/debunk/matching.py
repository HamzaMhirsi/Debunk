"""Match SBOM components against the local advisory database.

Ported from CyberDebunk's ``cve_matching.osv_matcher`` with two additions:
the *fixed version* to upgrade to, and a *priority* score that blends CVSS,
CISA KEV and EPSS so the dashboard can sort by real-world risk instead of
by CVSS alone.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from . import db
from . import versions as vers


@dataclass
class Component:
    ecosystem: str
    name: str
    version: Optional[str] = None
    constraint: Optional[str] = None
    manifest: Optional[str] = None
    direct: bool = True
    purl: Optional[str] = None


@dataclass
class Match:
    vuln_id: str
    component: Component
    confidence: str  # confirmed / undetermined
    fixed_version: Optional[str]
    reasons: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)


def normalise_name(ecosystem: str, name: str) -> str:
    name = (name or "").strip()
    eco = (ecosystem or "").lower()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco in {"go", "maven"}:
        return name  # case-sensitive identifiers
    return name.lower()


def version_status(version: str, ecosystem: str, ranges: list, explicit: list) -> str:
    """``confirmed`` / ``undetermined`` / ``not_affected`` for one affected entry."""
    for v in explicit or []:
        if vers.compare(version, str(v), ecosystem) == 0:
            return "confirmed"
    any_undetermined = False
    for rng in ranges or []:
        if not isinstance(rng, dict):
            continue
        if (rng.get("type") or "").upper() == "GIT":
            any_undetermined = any_undetermined or not explicit
            continue
        for introduced, fixed, last_affected in _intervals(rng.get("events") or []):
            res = vers.in_range(version, ecosystem=ecosystem, introduced=introduced, fixed=fixed,
                                last_affected=last_affected)
            if res is True:
                return "confirmed"
            if res is None:
                any_undetermined = True
    if not explicit and not ranges:
        return "undetermined"
    return "undetermined" if any_undetermined else "not_affected"


def _intervals(events: list) -> list[tuple[Optional[str], Optional[str], Optional[str]]]:
    """Split an OSV event list into [introduced, fixed|last_affected) intervals.

    OSV allows several introduced/fixed pairs in one range (e.g. a bug
    introduced in 1.0, fixed in 1.4, re-introduced in 2.0, fixed in 2.3).
    """
    out: list[tuple] = []
    introduced: Optional[str] = None
    open_ = False
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if "introduced" in ev:
            if open_:
                out.append((introduced, None, None))
            introduced, open_ = str(ev["introduced"]), True
        elif "fixed" in ev:
            out.append((introduced, str(ev["fixed"]), None))
            open_ = False
        elif "last_affected" in ev:
            out.append((introduced, None, str(ev["last_affected"])))
            open_ = False
    if open_:
        out.append((introduced, None, None))
    return out


def fixed_version_for(version: Optional[str], ecosystem: str, ranges: list) -> Optional[str]:
    """Smallest ``fixed`` event that is greater than *version* (or the
    smallest overall if we have no version)."""
    candidates: list[str] = []
    for rng in ranges or []:
        if (rng.get("type") or "").upper() == "GIT":
            continue
        for introduced, fixed, _ in _intervals(rng.get("events") or []):
            if not fixed:
                continue
            if version:
                if vers.in_range(version, ecosystem=ecosystem, introduced=introduced, fixed=fixed):
                    candidates.append(fixed)
            else:
                candidates.append(fixed)
    parsed = [(vers.parse_version(c, ecosystem), c) for c in candidates]
    parsed = [p for p in parsed if p[0] is not None]
    if not parsed:
        return None
    return min(parsed, key=lambda p: p[0])[1]


def match_component(comp: Component) -> list[Match]:
    norm = normalise_name(comp.ecosystem, comp.name)
    entries = db.rows(
        "SELECT a.vuln_id, a.ranges, a.versions FROM affected a JOIN vulns v ON v.id = a.vuln_id "
        "WHERE a.ecosystem = ? AND a.name_norm = ? AND v.withdrawn IS NULL",
        (comp.ecosystem, norm),
    )
    best: dict[str, Match] = {}
    for e in entries:
        ranges = db.jload(e["ranges"], [])
        explicit = db.jload(e["versions"], [])
        if comp.version:
            status = version_status(comp.version, comp.ecosystem, ranges, explicit)
            if status == "not_affected":
                continue
        else:
            status = "undetermined"
        m = Match(
            vuln_id=e["vuln_id"],
            component=comp,
            confidence=status,
            fixed_version=fixed_version_for(comp.version, comp.ecosystem, ranges),
            reasons=[
                f"advisory lists {comp.ecosystem}:{comp.name}",
                f"version {comp.version} is in an affected range" if status == "confirmed"
                else ("no pinned version — matched by package name" if not comp.version
                      else "version could not be confirmed against the advisory ranges"),
            ],
        )
        prev = best.get(m.vuln_id)
        if prev is None or (prev.confidence != "confirmed" and m.confidence == "confirmed"):
            best[m.vuln_id] = m
    return list(best.values())


SEVERITY_WEIGHT = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "MODERATE": 5.0, "LOW": 2.5}


def priority(cvss: Optional[float], severity: Optional[str], kev: bool, epss: Optional[float],
             confidence: str) -> float:
    """0–100 risk score. KEV (known exploited) dominates, then EPSS, then CVSS."""
    base = cvss if cvss is not None else SEVERITY_WEIGHT.get((severity or "").upper(), 4.0)
    score = base * 6.0                      # up to 60 from impact
    score += min(1.0, (epss or 0.0) * 4) * 20  # up to 20 from exploit probability
    if kev:
        score += 20
    if confidence != "confirmed":
        score *= 0.6
    return round(min(score, 100.0), 1)
