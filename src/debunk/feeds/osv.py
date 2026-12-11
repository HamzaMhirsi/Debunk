"""OSV.dev ingestion (GitHub Security Advisories, PyPA, Go, RustSec, ...).

First run per ecosystem: download ``<eco>/all.zip`` from the public OSV GCS
bucket and load every advisory. Later runs: read ``<eco>/modified_id.csv``
(newest first), fetch only the advisories modified since the last sync. If
too many changed, fall back to the zip (cheaper than thousands of GETs).
"""

from __future__ import annotations

import csv
import io
import json
import logging
import tempfile
import zipfile
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

import httpx

from .. import db
from ..matching import normalise_name
from .cvss import score_v3, severity_from_score

log = logging.getLogger(__name__)

BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
INCREMENTAL_LIMIT = 1500

Progress = Callable[[str], None]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def severity_of(adv: dict) -> tuple[str, Optional[float], Optional[str]]:
    vector = None
    score = None
    for sev in adv.get("severity") or []:
        if (sev.get("type") or "").startswith("CVSS_V3"):
            vector = sev.get("score")
            score = score_v3(vector or "")
            break
        if (sev.get("type") or "") == "CVSS_V4" and not vector:
            vector = sev.get("score")
    label = ((adv.get("database_specific") or {}).get("severity") or "").upper()
    if label == "MODERATE":
        label = "MEDIUM"
    if not label:
        for aff in adv.get("affected") or []:
            label = ((aff.get("ecosystem_specific") or {}).get("severity") or "").upper()
            if label:
                break
    if score is not None:
        label = severity_from_score(score)
    if (adv.get("id") or "").startswith("MAL-"):
        label = "CRITICAL"  # OSV malicious-package report: any installed version is compromised
    return (label or "UNKNOWN"), score, vector


def upsert_advisory(conn, adv: dict, source: str = "osv") -> None:
    vid = adv.get("id")
    if not vid:
        return
    severity, score, vector = severity_of(adv)
    aliases = [a for a in adv.get("aliases") or [] if isinstance(a, str)]
    if vid.startswith("CVE-"):
        aliases.append(vid)
    cwes = (adv.get("database_specific") or {}).get("cwe_ids") or []
    refs = [r.get("url") for r in adv.get("references") or [] if r.get("url")]
    conn.execute(
        "INSERT INTO vulns(id, summary, details, aliases, severity, cvss_score, cvss_vector, published, "
        "modified, withdrawn, refs, cwes, source) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(id) DO UPDATE SET summary=excluded.summary, details=excluded.details, "
        "aliases=excluded.aliases, severity=excluded.severity, cvss_score=excluded.cvss_score, "
        "cvss_vector=excluded.cvss_vector, published=excluded.published, modified=excluded.modified, "
        "withdrawn=excluded.withdrawn, refs=excluded.refs, cwes=excluded.cwes, source=excluded.source",
        (vid, adv.get("summary"), (adv.get("details") or "")[:20000], json.dumps(aliases), severity, score,
         vector, adv.get("published"), adv.get("modified"), adv.get("withdrawn"), json.dumps(refs[:40]),
         json.dumps(cwes), source),
    )
    conn.execute("DELETE FROM affected WHERE vuln_id = ?", (vid,))
    for aff in adv.get("affected") or []:
        pkg = aff.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if not eco or not name:
            continue
        eco = eco.split(":", 1)[0]  # "Debian:12" -> "Debian"
        conn.execute(
            "INSERT INTO affected(vuln_id, ecosystem, name, name_norm, ranges, versions) VALUES (?,?,?,?,?,?)",
            (vid, eco, name, normalise_name(eco, name), json.dumps(aff.get("ranges") or []),
             json.dumps((aff.get("versions") or [])[:2000])),
        )
    conn.execute("DELETE FROM aliases WHERE vuln_id = ?", (vid,))
    for cve in {a.upper() for a in aliases if a.upper().startswith("CVE-")}:
        conn.execute("INSERT OR IGNORE INTO aliases(vuln_id, cve_id) VALUES (?,?)", (vid, cve))


def _iter_zip(path: str) -> Iterable[dict]:
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if not name.endswith(".json"):
                continue
            try:
                yield json.loads(zf.read(name))
            except (json.JSONDecodeError, KeyError):
                continue


def full_sync(client: httpx.Client, ecosystem: str, progress: Progress) -> int:
    state = db.one("SELECT * FROM sync_state WHERE source = ?", (f"osv:{ecosystem}",)) or {}
    headers = {"If-None-Match": state["etag"]} if state.get("etag") else {}
    url = f"{BUCKET}/{ecosystem}/all.zip"
    progress(f"OSV {ecosystem}: downloading all.zip")
    with client.stream("GET", url, headers=headers, timeout=300) as resp:
        if resp.status_code == 304:
            progress(f"OSV {ecosystem}: unchanged")
            return 0
        resp.raise_for_status()
        etag = resp.headers.get("etag")
        with tempfile.NamedTemporaryFile(suffix=".zip") as tmp:
            for chunk in resp.iter_bytes(1 << 20):
                tmp.write(chunk)
            tmp.flush()
            n = 0
            conn = db.get()
            with db.tx(conn):
                for adv in _iter_zip(tmp.name):
                    upsert_advisory(conn, adv)
                    n += 1
                    if n % 5000 == 0:
                        progress(f"OSV {ecosystem}: {n} advisories")
    _save_state(f"osv:{ecosystem}", etag=etag, cursor=_now(), items=n)
    progress(f"OSV {ecosystem}: loaded {n} advisories")
    return n


def incremental_sync(client: httpx.Client, ecosystem: str, since: str, progress: Progress) -> Optional[int]:
    """Returns number updated, or ``None`` if a full sync is needed instead."""
    resp = client.get(f"{BUCKET}/{ecosystem}/modified_id.csv", timeout=120)
    resp.raise_for_status()
    changed: list[str] = []
    for row in csv.reader(io.StringIO(resp.text)):
        if len(row) < 2:
            continue
        modified, ident = row[0], row[1]
        if modified <= since:
            break  # file is sorted newest-first
        changed.append(ident.split("/")[-1])
        if len(changed) > INCREMENTAL_LIMIT:
            return None
    conn = db.get()
    n = 0
    with db.tx(conn):
        for vid in changed:
            r = client.get(f"{BUCKET}/{ecosystem}/{vid}.json", timeout=60)
            if r.status_code == 404:
                continue
            r.raise_for_status()
            upsert_advisory(conn, r.json())
            n += 1
    _save_state(f"osv:{ecosystem}", cursor=_now(), items=n)
    progress(f"OSV {ecosystem}: {n} new/updated advisories")
    return n


def sync_ecosystem(client: httpx.Client, ecosystem: str, progress: Progress, force_full: bool = False) -> int:
    state = db.one("SELECT cursor FROM sync_state WHERE source = ?", (f"osv:{ecosystem}",))
    if state and state.get("cursor") and not force_full:
        n = incremental_sync(client, ecosystem, state["cursor"], progress)
        if n is not None:
            return n
    return full_sync(client, ecosystem, progress)


def _save_state(source: str, *, etag: Optional[str] = None, cursor: Optional[str] = None, items: int = 0) -> None:
    with db.tx() as conn:
        conn.execute(
            "INSERT INTO sync_state(source, etag, cursor, last_run, last_success, items, status, error) "
            "VALUES (?,?,?,?,?,?, 'ok', NULL) ON CONFLICT(source) DO UPDATE SET "
            "etag=COALESCE(excluded.etag, sync_state.etag), cursor=COALESCE(excluded.cursor, sync_state.cursor), "
            "last_run=excluded.last_run, last_success=excluded.last_success, items=excluded.items, "
            "status='ok', error=NULL",
            (source, etag, cursor, _now(), _now(), items),
        )
