"""Local HTTP API + dashboard.

Security model: this server can read and write files in registered project
folders, so it is local-only by default.

* binds to 127.0.0.1 unless you pass ``--host`` explicitly;
* rejects requests whose ``Host`` header is not a local name (DNS rebinding);
* every state-changing request must carry ``X-Debunk: 1`` — browsers can't add
  that cross-origin without a CORS preflight, which we never approve (CSRF);
* optional ``DEBUNK_TOKEN`` for when you do expose it on a network.
"""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__, config, db, fix, scan
from .feeds import runner, start_scheduler
from .fix import llm
from .sbom import from_sbom_file, to_cyclonedx

WEB = Path(__file__).parent / "web"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}

@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.get()
    if os.environ.get("DEBUNK_NO_SCHEDULER") != "1":
        start_scheduler()
    yield


app = FastAPI(title="Debunk by CyberDebunk", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json",
              lifespan=lifespan)


@app.middleware("http")
async def guard(request: Request, call_next):
    allowed = {h.strip() for h in os.environ.get("DEBUNK_ALLOWED_HOSTS", "").split(",") if h.strip()}
    host = (request.headers.get("host") or "").rsplit(":", 1)[0].lower()
    if host not in LOCAL_HOSTS and host not in allowed:
        return JSONResponse({"detail": "host not allowed (set DEBUNK_ALLOWED_HOSTS)"}, status_code=403)
    token = os.environ.get("DEBUNK_TOKEN")
    if request.url.path.startswith("/api/"):
        if token and request.headers.get("authorization") != f"Bearer {token}" \
                and request.query_params.get("token") != token:
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
        if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-debunk") != "1":
            return JSONResponse({"detail": "missing X-Debunk header"}, status_code=403)
    resp = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-cache"  # revalidate so upgrades never serve stale JS
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'")
    return resp


def _err(e: Exception, code: int = 400):
    raise HTTPException(status_code=code, detail=str(e))


# ─── overview ───────────────────────────────────────────────────────────────

@app.get("/api/stats")
def stats():
    return {
        "version": __version__,
        "advisories": db.one("SELECT COUNT(*) n FROM vulns")["n"],
        "cves": db.one("SELECT COUNT(*) n FROM cves")["n"],
        "kev": db.one("SELECT COUNT(*) n FROM cves WHERE kev=1")["n"],
        "projects": db.one("SELECT COUNT(*) n FROM projects")["n"],
        "open_findings": db.one("SELECT COUNT(*) n FROM findings WHERE status='open'")["n"],
        "by_severity": {r["severity"] or "UNKNOWN": r["n"] for r in db.rows(
            "SELECT severity, COUNT(*) n FROM findings WHERE status='open' GROUP BY severity")},
        "fixes_applied": db.one("SELECT COUNT(*) n FROM fixes WHERE status='applied'")["n"],
        "by_ecosystem": db.rows("SELECT ecosystem, COUNT(DISTINCT vuln_id) n FROM affected GROUP BY ecosystem "
                                "ORDER BY n DESC LIMIT 12"),
        "recent": db.rows("SELECT id, summary, severity, modified FROM vulns ORDER BY modified DESC LIMIT 8"),
        "top_findings": _top_packages(),
        "sync": db.rows("SELECT source, last_success, status, items FROM sync_state ORDER BY source"),
        "llm": config.llm_settings().public(),
    }


def _top_packages(limit: int = 8) -> list[dict]:
    """Highest-risk packages (not advisories) so one upgrade isn't listed eight times."""
    from .versions import max_version

    out = db.rows(
        "SELECT p.id AS project_id, p.name AS project, f.ecosystem, f.package, f.version, MAX(f.priority) AS priority, "
        "MAX(f.kev) AS kev, COUNT(*) AS advisories, group_concat(f.fixed_version, '|') AS fixes, "
        "MIN(CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 "
        "ELSE 4 END) AS sev_rank, (SELECT id FROM findings g WHERE g.project_id=f.project_id AND "
        "g.package=f.package AND g.version=f.version AND g.status='open' ORDER BY g.priority DESC LIMIT 1) AS id "
        "FROM findings f JOIN projects p ON p.id=f.project_id WHERE f.status='open' "
        "GROUP BY f.project_id, f.package, f.version ORDER BY priority DESC LIMIT ?", (limit,))
    for r in out:
        r["severity"] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"][r.pop("sev_rank")]
        r["fixed_version"] = max_version([x for x in (r.pop("fixes") or "").split("|") if x], r["ecosystem"])
    return out


# ─── vulnerability database ─────────────────────────────────────────────────

@app.get("/api/vulns")
def list_vulns(q: str = "", ecosystem: str = "", severity: str = "", kev: bool = False, kind: str = "vuln",
               page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
    where, params = ["v.withdrawn IS NULL"], []
    if kind == "vuln":
        where.append("v.id NOT LIKE 'MAL-%'")
    elif kind == "malware":
        where.append("v.id LIKE 'MAL-%'")
    if q:
        if q.upper().startswith(("CVE-", "GHSA-", "PYSEC-", "GO-", "RUSTSEC-")):
            where.append("(v.id = ? OR v.id IN (SELECT vuln_id FROM aliases WHERE cve_id = ?))")
            params += [q.upper() if not q.upper().startswith("GHSA") else q, q.upper()]
        else:
            where.append("(v.summary LIKE ? OR v.id IN (SELECT vuln_id FROM affected WHERE name_norm LIKE ?))")
            params += [f"%{q}%", f"%{q.lower()}%"]
    if ecosystem:
        where.append("v.id IN (SELECT vuln_id FROM affected WHERE ecosystem = ?)")
        params.append(ecosystem)
    if severity:
        where.append("v.severity = ?")
        params.append(severity.upper())
    if kev:
        where.append("v.id IN (SELECT a.vuln_id FROM aliases a JOIN cves c ON c.id=a.cve_id WHERE c.kev=1)")
    w = " AND ".join(where)
    total = db.one(f"SELECT COUNT(*) n FROM vulns v WHERE {w}", tuple(params))["n"]
    items = db.rows(
        f"SELECT v.id, v.summary, v.severity, v.cvss_score, v.published, v.modified, v.aliases, "
        f"(SELECT group_concat(DISTINCT ecosystem || ':' || name) FROM affected WHERE vuln_id=v.id) AS packages "
        f"FROM vulns v WHERE {w} ORDER BY v.modified DESC LIMIT ? OFFSET ?",
        tuple(params) + (size, (page - 1) * size))
    for it in items:
        it["aliases"] = db.jload(it["aliases"], [])
        it["packages"] = (it["packages"] or "").split(",")[:6]
    return {"total": total, "page": page, "size": size, "items": items}


@app.get("/api/vulns/{vuln_id}")
def get_vuln(vuln_id: str):
    v = db.one("SELECT * FROM vulns WHERE id = ?", (vuln_id,))
    if not v:
        cve = db.one("SELECT * FROM cves WHERE id = ?", (vuln_id.upper(),))
        if cve:
            cve["advisories"] = [r["vuln_id"] for r in db.rows("SELECT vuln_id FROM aliases WHERE cve_id=?",
                                                               (cve["id"],))]
            return {"type": "cve", **cve, "refs": db.jload(cve["refs"], []), "cwes": db.jload(cve["cwes"], [])}
        raise HTTPException(404, "not found")
    for k in ("aliases", "refs", "cwes"):
        v[k] = db.jload(v[k], [])
    v["affected"] = [{**a, "ranges": db.jload(a["ranges"], []), "versions": len(db.jload(a["versions"], []))}
                     for a in db.rows("SELECT ecosystem, name, ranges, versions FROM affected WHERE vuln_id=?",
                                      (vuln_id,))]
    cves = [r["cve_id"] for r in db.rows("SELECT cve_id FROM aliases WHERE vuln_id=?", (vuln_id,))]
    v["cves"] = db.rows(f"SELECT * FROM cves WHERE id IN ({','.join('?' * len(cves))})", tuple(cves)) if cves else []
    v["projects"] = db.rows("SELECT DISTINCT p.id, p.name, f.package, f.version, f.status, f.id AS finding_id "
                            "FROM findings f JOIN projects p ON p.id=f.project_id WHERE f.vuln_id=?", (vuln_id,))
    return {"type": "advisory", **v}


# ─── sync ───────────────────────────────────────────────────────────────────

@app.get("/api/sync")
def sync_status():
    return {**runner.status(), "settings": {k: v for k, v in config.sync_settings().items() if k != "nvd_api_key"}}


@app.post("/api/sync")
def sync_start(body: dict = Body(default={})):
    try:
        runner.run_async(body.get("sources") or None, force_full=bool(body.get("full")))
    except RuntimeError as e:
        _err(e, 409)
    return {"started": True}


@app.put("/api/sync/settings")
def sync_settings(body: dict = Body(...)):
    allowed = {k: body[k] for k in ("ecosystems", "nvd_enabled", "interval_hours", "auto_sync") if k in body}
    s = config.load_settings().get("sync", {})
    s.update(allowed)
    config.save_settings({"sync": s})
    return config.sync_settings() | {"nvd_api_key": ""}


# ─── projects ───────────────────────────────────────────────────────────────

@app.get("/api/projects")
def projects():
    out = db.rows("SELECT * FROM projects ORDER BY name")
    for p in out:
        p.update(scan.project_summary(p["id"]))
        p["components"] = db.one("SELECT COUNT(*) n FROM components WHERE project_id=?", (p["id"],))["n"]
    return out


@app.post("/api/projects")
def add_project(body: dict = Body(...)):
    try:
        p = scan.ensure_project(body["path"], body.get("name"))
    except (KeyError, ValueError) as e:
        _err(e)
    if body.get("scan", True):
        scan.scan_project(p["id"])
    return db.one("SELECT * FROM projects WHERE id=?", (p["id"],))


@app.delete("/api/projects/{pid}")
def delete_project(pid: int):
    with db.tx() as conn:
        conn.execute("DELETE FROM projects WHERE id=?", (pid,))
    return {"deleted": pid}


@app.post("/api/projects/{pid}/scan")
def rescan(pid: int):
    try:
        return scan.scan_project(pid)
    except ValueError as e:
        _err(e, 404)


@app.post("/api/projects/{pid}/sbom-import")
def import_sbom(pid: int, body: dict = Body(...)):
    """Body: a CycloneDX or SPDX JSON document."""
    comps = from_sbom_file(body)
    if not comps:
        _err(ValueError("no package URLs (purl) found in that SBOM"))
    return scan.scan_project(pid, components=comps)


@app.get("/api/projects/{pid}")
def project(pid: int):
    p = db.one("SELECT * FROM projects WHERE id=?", (pid,))
    if not p:
        raise HTTPException(404, "not found")
    p.update(scan.project_summary(pid))
    p["components"] = db.rows("SELECT * FROM components WHERE project_id=? ORDER BY ecosystem, name", (pid,))
    p["findings"] = db.rows(
        "SELECT f.*, v.summary, (SELECT status FROM fixes x WHERE x.finding_id=f.id ORDER BY x.id DESC LIMIT 1) "
        "AS fix_status FROM findings f LEFT JOIN vulns v ON v.id=f.vuln_id WHERE f.project_id=? "
        "ORDER BY f.status='open' DESC, f.priority DESC", (pid,))
    for f in p["findings"]:
        f["cve_ids"] = db.jload(f["cve_ids"], [])
    return p


@app.get("/api/projects/{pid}/sbom")
def project_sbom(pid: int, download: bool = False):
    p = db.one("SELECT * FROM projects WHERE id=?", (pid,))
    if not p:
        raise HTTPException(404, "not found")
    bom = to_cyclonedx(p["name"], db.rows("SELECT * FROM components WHERE project_id=?", (pid,)),
                       db.rows("SELECT * FROM findings WHERE project_id=?", (pid,)), __version__)
    headers = {"Content-Disposition": f'attachment; filename="{p["name"]}.cdx.json"'} if download else {}
    return Response(json.dumps(bom, indent=2), media_type="application/vnd.cyclonedx+json", headers=headers)


# ─── findings & fixes ───────────────────────────────────────────────────────

@app.patch("/api/findings/{fid}")
def update_finding(fid: int, body: dict = Body(...)):
    status = body.get("status")
    if status not in ("open", "ignored"):
        _err(ValueError("status must be open or ignored"))
    with db.tx() as conn:
        conn.execute("UPDATE findings SET status=? WHERE id=?", (status, fid))
    return {"id": fid, "status": status}


@app.get("/api/findings/{fid}/payload")
def fix_payload(fid: int):
    try:
        return fix.build_payload(fid)
    except ValueError as e:
        _err(e, 404)


@app.get("/api/findings/{fid}/fix")
def finding_fix(fid: int):
    return fix.latest_fix(fid) or {}


@app.post("/api/findings/{fid}/fix")
def make_fix(fid: int, body: dict = Body(default={})):
    try:
        return fix.propose_fix(fid, use_ai=body.get("ai", True))
    except llm.LLMError as e:
        _err(e, 502)
    except ValueError as e:
        _err(e)


@app.post("/api/fixes/{xid}/apply")
def apply(xid: int):
    try:
        return fix.apply_fix(xid)
    except ValueError as e:
        _err(e, 409)


@app.post("/api/fixes/{xid}/reject")
def reject(xid: int):
    fix.reject_fix(xid)
    return {"rejected": xid}


# ─── settings (BYOK) ────────────────────────────────────────────────────────

@app.get("/api/settings")
def get_settings():
    return {"llm": config.llm_settings().public(), "providers": list(config.DEFAULT_MODELS),
            "default_models": config.DEFAULT_MODELS, "home": str(config.home())}


@app.put("/api/settings/llm")
def put_llm(body: dict = Body(...)):
    provider = body.get("provider") or "anthropic"
    if provider not in config.DEFAULT_MODELS:
        _err(ValueError("unknown provider"))
    config.save_settings({"llm": {"provider": provider, "model": body.get("model", ""),
                                  "base_url": body.get("base_url", ""), "effort": body.get("effort", "high")}})
    if body.get("api_key") is not None and body.get("api_key") != "":
        config.save_api_key(provider, body["api_key"].strip())
    if body.get("clear_key"):
        config.save_api_key(provider, "")
    return config.llm_settings().public()


@app.post("/api/settings/llm/test")
def test_llm():
    try:
        r = llm.ping(config.llm_settings())
        return {"ok": True, "model": r.model, "reply": r.text[:80]}
    except llm.LLMError as e:
        return {"ok": False, "error": str(e)}


# ─── static dashboard ───────────────────────────────────────────────────────

app.mount("/static", StaticFiles(directory=WEB), name="static")


@app.api_route("/", methods=["GET", "HEAD"])
def index():
    return FileResponse(WEB / "index.html")


def run(host: str = "127.0.0.1", port: int = 7878, open_browser: bool = False) -> None:
    import uvicorn

    if open_browser:
        import threading
        import webbrowser

        threading.Timer(1.2, lambda: webbrowser.open(f"http://localhost:{port}")).start()
    uvicorn.run(app, host=host, port=port, log_level="info")

