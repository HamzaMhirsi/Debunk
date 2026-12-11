import json

import pytest

from debunk import db
from debunk.feeds.osv import upsert_advisory


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own DEBUNK_HOME and SQLite file."""
    home = tmp_path / "home"
    monkeypatch.setenv("DEBUNK_HOME", str(home))
    monkeypatch.setenv("DEBUNK_NO_SCHEDULER", "1")
    for var in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "DEBUNK_LLM_PROVIDER", "DEBUNK_LLM_API_KEY", "DEBUNK_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    db._local.__dict__.clear()
    yield home
    db._local.__dict__.clear()


def advisory(vid, eco, name, events, *, aliases=(), severity="HIGH", summary="test advisory", details=""):
    return {
        "id": vid, "summary": summary, "details": details, "aliases": list(aliases),
        "modified": "2024-01-01T00:00:00Z", "published": "2024-01-01T00:00:00Z",
        "database_specific": {"severity": severity},
        "affected": [{"package": {"ecosystem": eco, "name": name},
                      "ranges": [{"type": "ECOSYSTEM", "events": events}]}],
    }


@pytest.fixture
def load():
    def _load(*advs):
        conn = db.get()
        with db.tx(conn):
            for a in advs:
                upsert_advisory(conn, json.loads(json.dumps(a)))
    return _load
