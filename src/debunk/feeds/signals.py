"""Exploitation signals and the CVE catalogue.

* CISA KEV  – CVEs known to be exploited in the wild.
* FIRST EPSS – daily probability that a CVE gets exploited in the next 30 days.
* NVD 2.0   – CVE descriptions + CVSS for every CVE (optional, incremental).
"""

from __future__ import annotations

import csv
import gzip
import io
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

import httpx

from .. import db
from .cvss import severity_from_score
from .osv import _save_state

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URLS = [
    "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    "https://epss.cyentia.com/epss_scores-current.csv.gz",
]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

Progress = Callable[[str], None]


def _ensure_cve(conn, cve_id: str) -> None:
    conn.execute("INSERT OR IGNORE INTO cves(id) VALUES (?)", (cve_id,))


def sync_kev(client: httpx.Client, progress: Progress) -> int:
    progress("CISA KEV: downloading")
    r = client.get(KEV_URL, timeout=120)
    r.raise_for_status()
    items = r.json().get("vulnerabilities") or []
    conn = db.get()
    with db.tx(conn):
        conn.execute("UPDATE cves SET kev = 0")
        for v in items:
            cid = (v.get("cveID") or "").upper()
            if not cid:
                continue
            _ensure_cve(conn, cid)
            conn.execute(
                "UPDATE cves SET kev=1, kev_added=?, kev_due=?, kev_ransomware=?, "
                "description=COALESCE(description, ?) WHERE id=?",
                (v.get("dateAdded"), v.get("dueDate"), v.get("knownRansomwareCampaignUse"),
                 v.get("shortDescription"), cid),
            )
    _save_state("kev", items=len(items))
    progress(f"CISA KEV: {len(items)} known-exploited CVEs")
    return len(items)


def sync_epss(client: httpx.Client, progress: Progress) -> int:
    progress("EPSS: downloading daily scores")
    last_err: Optional[Exception] = None
    for url in EPSS_URLS:
        try:
            r = client.get(url, timeout=180, follow_redirects=True)
            r.raise_for_status()
            break
        except httpx.HTTPError as e:  # try the mirror
            last_err = e
    else:
        raise RuntimeError(f"EPSS download failed: {last_err}")
    text = gzip.decompress(r.content).decode()
    lines = [ln for ln in text.splitlines() if not ln.startswith("#")]
    conn = db.get()
    n = 0
    with db.tx(conn):
        for row in csv.DictReader(io.StringIO("\n".join(lines))):
            cid = (row.get("cve") or "").upper()
            if not cid:
                continue
            _ensure_cve(conn, cid)
            conn.execute("UPDATE cves SET epss=?, epss_percentile=? WHERE id=?",
                         (float(row.get("epss") or 0), float(row.get("percentile") or 0), cid))
            n += 1
    _save_state("epss", items=n)
    progress(f"EPSS: {n} scores")
    return n


def _nvd_fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _parse_nvd_cve(item: dict) -> dict:
    cve = item.get("cve") or {}
    desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), None)
    score = vector = sev = None
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if arr:
            data = arr[0].get("cvssData") or {}
            score = data.get("baseScore")
            vector = data.get("vectorString")
            sev = (data.get("baseSeverity") or arr[0].get("baseSeverity") or severity_from_score(score)).upper()
            break
    cwes = sorted({d.get("value") for w in cve.get("weaknesses") or [] for d in w.get("description") or []
                   if (d.get("value") or "").startswith("CWE-")})
    refs = [r.get("url") for r in cve.get("references") or [] if r.get("url")][:40]
    return {"id": cve.get("id"), "description": desc, "published": cve.get("published"),
            "modified": cve.get("lastModified"), "cvss_score": score, "cvss_vector": vector,
            "cvss_severity": sev, "cwes": cwes, "refs": refs}


def sync_nvd(client: httpx.Client, progress: Progress, api_key: str = "", since: Optional[str] = None) -> int:
    """Incremental NVD pull by lastModified window (max 120 days per query)."""
    import json

    state = db.one("SELECT cursor FROM sync_state WHERE source='nvd'") or {}
    now = datetime.now(timezone.utc)
    start_s = since or state.get("cursor")
    start = datetime.fromisoformat(start_s.replace("Z", "+00:00")) if start_s else now - timedelta(days=30)
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    headers = {"apiKey": api_key} if api_key else {}
    delay = 0.7 if api_key else 6.5  # NVD public rate limits
    total = 0
    conn = db.get()
    while start < now:
        end = min(start + timedelta(days=119), now)
        index = 0
        while True:
            params = {"lastModStartDate": _nvd_fmt(start), "lastModEndDate": _nvd_fmt(end),
                      "startIndex": index, "resultsPerPage": 2000}
            r = client.get(NVD_URL, params=params, headers=headers, timeout=120)
            if r.status_code in (403, 429, 503):
                time.sleep(30)
                continue
            r.raise_for_status()
            data = r.json()
            vulns = data.get("vulnerabilities") or []
            with db.tx(conn):
                for item in vulns:
                    c = _parse_nvd_cve(item)
                    if not c["id"]:
                        continue
                    _ensure_cve(conn, c["id"])
                    conn.execute(
                        "UPDATE cves SET description=?, published=?, modified=?, cvss_score=?, cvss_vector=?, "
                        "cvss_severity=?, cwes=?, refs=? WHERE id=?",
                        (c["description"], c["published"], c["modified"], c["cvss_score"], c["cvss_vector"],
                         c["cvss_severity"], json.dumps(c["cwes"]), json.dumps(c["refs"]), c["id"]),
                    )
            total += len(vulns)
            index += len(vulns)
            progress(f"NVD: {total} CVEs ({start.date()} → {end.date()})")
            if not vulns or index >= data.get("totalResults", 0):
                break
            time.sleep(delay)
        _save_state("nvd", cursor=end.strftime("%Y-%m-%dT%H:%M:%SZ"), items=total)
        start = end
        time.sleep(delay)
    return total
