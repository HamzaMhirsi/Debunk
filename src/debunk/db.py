"""SQLite storage. One file, no server, WAL mode so the sync thread and the
dashboard can work at the same time."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from . import config

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

-- Package advisories (OSV schema: GHSA, PYSEC, GO, RUSTSEC, ...)
CREATE TABLE IF NOT EXISTS vulns (
    id          TEXT PRIMARY KEY,
    summary     TEXT,
    details     TEXT,
    aliases     TEXT,          -- JSON list
    severity    TEXT,          -- CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN
    cvss_score  REAL,
    cvss_vector TEXT,
    published   TEXT,
    modified    TEXT,
    withdrawn   TEXT,
    refs        TEXT,          -- JSON list of urls
    cwes        TEXT,          -- JSON list
    source      TEXT
);
CREATE INDEX IF NOT EXISTS vulns_modified ON vulns(modified);

CREATE TABLE IF NOT EXISTS affected (
    vuln_id   TEXT NOT NULL REFERENCES vulns(id) ON DELETE CASCADE,
    ecosystem TEXT NOT NULL,
    name      TEXT NOT NULL,
    name_norm TEXT NOT NULL,
    ranges    TEXT,            -- JSON
    versions  TEXT             -- JSON
);
CREATE INDEX IF NOT EXISTS affected_pkg ON affected(ecosystem, name_norm);
CREATE INDEX IF NOT EXISTS affected_vuln ON affected(vuln_id);

-- CVE catalogue (NVD) + exploitation signals (CISA KEV, FIRST EPSS)
CREATE TABLE IF NOT EXISTS cves (
    id            TEXT PRIMARY KEY,
    description   TEXT,
    published     TEXT,
    modified      TEXT,
    cvss_score    REAL,
    cvss_severity TEXT,
    cvss_vector   TEXT,
    cwes          TEXT,
    refs          TEXT,
    kev           INTEGER DEFAULT 0,
    kev_added     TEXT,
    kev_due       TEXT,
    kev_ransomware TEXT,
    epss          REAL,
    epss_percentile REAL
);

-- vuln <-> CVE alias lookup
CREATE TABLE IF NOT EXISTS aliases (
    vuln_id TEXT NOT NULL,
    cve_id  TEXT NOT NULL,
    PRIMARY KEY (vuln_id, cve_id)
);
CREATE INDEX IF NOT EXISTS aliases_cve ON aliases(cve_id);

CREATE TABLE IF NOT EXISTS sync_state (
    source        TEXT PRIMARY KEY,
    etag          TEXT,
    last_modified TEXT,
    cursor        TEXT,
    last_run      TEXT,
    last_success  TEXT,
    items         INTEGER DEFAULT 0,
    status        TEXT,
    error         TEXT
);

CREATE TABLE IF NOT EXISTS projects (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    path       TEXT NOT NULL UNIQUE,
    created    TEXT DEFAULT (datetime('now')),
    last_scan  TEXT
);

CREATE TABLE IF NOT EXISTS components (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    ecosystem  TEXT NOT NULL,
    name       TEXT NOT NULL,
    version    TEXT,
    constraint_ TEXT,
    purl       TEXT,
    manifest   TEXT,
    direct     INTEGER DEFAULT 1
);
CREATE INDEX IF NOT EXISTS components_project ON components(project_id);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id    INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    vuln_id       TEXT NOT NULL,
    cve_ids       TEXT,
    ecosystem     TEXT,
    package       TEXT,
    version       TEXT,
    fixed_version TEXT,
    manifest      TEXT,
    confidence    TEXT,
    severity      TEXT,
    cvss_score    REAL,
    kev           INTEGER DEFAULT 0,
    epss          REAL,
    priority      REAL,
    status        TEXT DEFAULT 'open',   -- open / fixed / ignored
    first_seen    TEXT DEFAULT (datetime('now')),
    last_seen     TEXT DEFAULT (datetime('now')),
    UNIQUE (project_id, vuln_id, package, version)
);

CREATE TABLE IF NOT EXISTS fixes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    created     TEXT DEFAULT (datetime('now')),
    kind        TEXT,      -- upgrade / code / upgrade+code / mitigation
    provider    TEXT,
    model       TEXT,
    diff        TEXT,
    files       TEXT,      -- JSON {path: new_content}
    explanation TEXT,
    commands    TEXT,      -- JSON list of follow-up commands (lockfile regen)
    status      TEXT DEFAULT 'proposed',  -- proposed / applied / rejected
    input_tokens  INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0
);
"""

_local = threading.local()
_init_lock = threading.Lock()
_initialised: set[str] = set()


def connect(path: Path | None = None) -> sqlite3.Connection:
    path = Path(path or config.db_path())
    conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    key = str(path)
    with _init_lock:
        if key not in _initialised:
            conn.executescript(SCHEMA)
            _initialised.add(key)
    return conn


def get() -> sqlite3.Connection:
    """Thread-local connection to the configured DB."""
    want = str(config.db_path())
    conn = getattr(_local, "conn", None)
    if conn is None or getattr(_local, "path", None) != want:
        conn = connect()
        _local.conn, _local.path = conn, want
    return conn


@contextmanager
def tx(conn: sqlite3.Connection | None = None) -> Iterator[sqlite3.Connection]:
    conn = conn or get()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def rows(sql: str, params: tuple | dict = ()) -> list[dict[str, Any]]:
    return [dict(r) for r in get().execute(sql, params).fetchall()]


def one(sql: str, params: tuple | dict = ()) -> dict[str, Any] | None:
    r = get().execute(sql, params).fetchone()
    return dict(r) if r else None


def jload(value: str | None, default: Any = None) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default
