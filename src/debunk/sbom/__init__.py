"""Build an SBOM (list of components) from a source tree, or import one."""

from __future__ import annotations

import fnmatch
import json
import os
import urllib.parse
from pathlib import Path
from typing import Iterable

from ..matching import Component, normalise_name
from .parsers import LOCKFILES, parser_for

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next", ".nuxt", "target",
    "vendor", ".tox", ".mypy_cache", ".pytest_cache", "site-packages", ".gradle", ".idea", "coverage", ".debunk",
}
MAX_FILE_BYTES = 20 * 1024 * 1024

PURL_TYPES = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "Maven": "maven", "crates.io": "cargo",
              "RubyGems": "gem", "Packagist": "composer", "NuGet": "nuget"}
PURL_TO_ECO = {v: k for k, v in PURL_TYPES.items()}


def purl(c: Component) -> str:
    t = PURL_TYPES.get(c.ecosystem, c.ecosystem.lower())
    name = c.name
    if t == "maven" and ":" in name:
        g, a = name.split(":", 1)
        core = f"pkg:maven/{urllib.parse.quote(g)}/{urllib.parse.quote(a)}"
    elif t == "npm" and name.startswith("@"):
        scope, n = name.split("/", 1)
        core = f"pkg:npm/{urllib.parse.quote(scope)}/{urllib.parse.quote(n)}"
    else:
        core = f"pkg:{t}/{urllib.parse.quote(name, safe='/')}"
    return core + (f"@{urllib.parse.quote(c.version, safe='')}" if c.version else "")


def _excluded(rel: str, patterns: Iterable[str]) -> bool:
    """True if a root-relative POSIX path matches an --exclude glob (``examples``, ``tests/*``, ``**/fixtures``)."""
    for pat in patterns:
        pat = pat.strip().strip("/")
        if pat and (fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat.removeprefix("**/"))
                    or (pat.startswith("**/") and fnmatch.fnmatch(rel, "*/" + pat[3:]))):
            return True
    return False


def iter_manifests(root: Path, exclude: Iterable[str] = ()) -> Iterable[Path]:
    exclude = list(exclude)
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath).relative_to(root).as_posix()
        prefix = "" if here == "." else here + "/"
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")
                       and not _excluded(prefix + d, exclude)]
        for fn in filenames:
            if parser_for(fn) and not _excluded(prefix + fn, exclude):
                yield Path(dirpath) / fn


def scan_tree(root: str | Path, exclude: Iterable[str] = ()) -> list[Component]:
    """Parse every manifest/lockfile under *root* and dedupe.

    *exclude* holds root-relative glob patterns for folders or files to skip.

    Rules: a lockfile version beats a manifest range for the same package in
    the same directory; a versioned entry beats an unversioned one; direct
    flags from manifests are kept.
    """
    root = Path(root).resolve()
    by_key: dict[tuple, Component] = {}
    declared: set[tuple] = set()
    for path in iter_manifests(root, exclude):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        is_lock = path.name in LOCKFILES
        for c in parser_for(path.name)(text, rel):
            key_name = (c.ecosystem, normalise_name(c.ecosystem, c.name))
            if not is_lock:
                declared.add(key_name)
            key = key_name + (c.version or "",)
            if c.version:
                by_key.pop(key_name + ("",), None)  # versioned replaces unversioned
            elif any(k[:2] == key_name and k[2] for k in by_key):
                # keep the manifest declaration info on the versioned entry
                for k, existing in by_key.items():
                    if k[:2] == key_name and k[2] and not existing.constraint:
                        existing.constraint = c.constraint
                continue
            existing = by_key.get(key)
            if existing:
                if not is_lock and existing.manifest and Path(existing.manifest).name in LOCKFILES:
                    existing.constraint = existing.constraint or c.constraint
                continue
            by_key[key] = c
    out = []
    for (eco, norm, _), c in by_key.items():
        c.direct = (eco, norm) in declared or c.direct
        c.purl = purl(c)
        out.append(c)
    out.sort(key=lambda c: (c.ecosystem, c.name.lower(), c.version or ""))
    return out


# ─── CycloneDX ──────────────────────────────────────────────────────────────

def to_cyclonedx(project_name: str, components: list[dict], findings: list[dict], tool_version: str) -> dict:
    """CycloneDX 1.5 JSON with an embedded ``vulnerabilities`` section (VEX)."""
    from datetime import datetime, timezone

    comps = []
    refs = {}
    for c in components:
        ref = c.get("purl") or f"{c['ecosystem']}:{c['name']}@{c.get('version') or ''}"
        refs[(c["ecosystem"], c["name"], c.get("version"))] = ref
        comps.append({
            "type": "library", "bom-ref": ref, "name": c["name"],
            **({"version": c["version"]} if c.get("version") else {}),
            **({"purl": c["purl"]} if c.get("purl") else {}),
            "scope": "required" if c.get("direct") else "optional",
            "properties": [{"name": "debunk:manifest", "value": c.get("manifest") or ""},
                           {"name": "debunk:ecosystem", "value": c["ecosystem"]}],
        })
    vulns = []
    for f in findings:
        ref = refs.get((f["ecosystem"], f["package"], f.get("version")))
        state = {"fixed": "resolved", "ignored": "not_affected"}.get(f.get("status"), "exploitable")
        v = {
            "bom-ref": f"{f['vuln_id']}:{ref}", "id": f["vuln_id"],
            "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{f['vuln_id']}"},
            "ratings": [{"severity": (f.get("severity") or "unknown").lower(),
                         **({"score": f["cvss_score"], "method": "CVSSv31"} if f.get("cvss_score") else {})}],
            "affects": [{"ref": ref}] if ref else [],
            "analysis": {"state": state},
            "properties": [{"name": "debunk:priority", "value": str(f.get("priority"))},
                           {"name": "debunk:kev", "value": str(bool(f.get("kev"))).lower()}],
        }
        if f.get("fixed_version"):
            v["recommendation"] = f"Upgrade {f['package']} to {f['fixed_version']} or later"
        cves = json.loads(f.get("cve_ids") or "[]")
        if cves:
            v["references"] = [{"id": c, "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{c}"}}
                               for c in cves]
        vulns.append(v)
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "debunk", "version": tool_version}]},
            "component": {"type": "application", "name": project_name, "bom-ref": "root"},
        },
        "components": comps,
        "vulnerabilities": vulns,
    }


def from_sbom_file(data: dict) -> list[Component]:
    """Import components from a CycloneDX or SPDX JSON SBOM produced elsewhere."""
    purls: list[str] = []
    if data.get("bomFormat") == "CycloneDX":
        stack = list(data.get("components") or [])
        while stack:
            c = stack.pop()
            if c.get("purl"):
                purls.append(c["purl"])
            stack.extend(c.get("components") or [])
    elif data.get("spdxVersion"):
        for p in data.get("packages") or []:
            for ref in p.get("externalRefs") or []:
                if ref.get("referenceType") == "purl":
                    purls.append(ref.get("referenceLocator"))
    out = []
    for p in purls:
        c = parse_purl(p)
        if c:
            c.manifest = "imported-sbom"
            out.append(c)
    return out


def parse_purl(p: str) -> Component | None:
    if not p or not p.startswith("pkg:"):
        return None
    body = p[4:].split("?", 1)[0].split("#", 1)[0]
    t, _, rest = body.partition("/")
    eco = PURL_TO_ECO.get(t)
    if not eco:
        return None
    version = None
    if "@" in rest.lstrip("@"):
        idx = rest.rfind("@")
        rest, version = rest[:idx], urllib.parse.unquote(rest[idx + 1:])
    parts = [urllib.parse.unquote(x) for x in rest.split("/")]
    if eco == "Maven" and len(parts) >= 2:
        name = f"{parts[0]}:{parts[1]}"
    else:
        name = "/".join(parts)
    return Component(ecosystem=eco, name=name, version=version, purl=p)
