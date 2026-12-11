from fastapi.testclient import TestClient

from debunk.api import app

H = {"X-Debunk": "1"}


def client():
    return TestClient(app, base_url="http://localhost")


def test_dashboard_and_stats():
    c = client()
    assert c.get("/").status_code == 200
    s = c.get("/api/stats").json()
    assert s["advisories"] == 0 and s["llm"]["provider"] == "anthropic"
    assert "api_key" not in s["llm"]


def test_rejects_foreign_host_header():
    c = TestClient(app, base_url="http://evil.example")
    assert c.get("/api/stats").status_code == 403


def test_mutations_need_csrf_header(tmp_path):
    c = client()
    assert c.post("/api/projects", json={"path": str(tmp_path)}).status_code == 403
    r = c.post("/api/projects", json={"path": str(tmp_path)}, headers=H)
    assert r.status_code == 200 and r.json()["path"] == str(tmp_path.resolve())


def test_token_mode(monkeypatch):
    monkeypatch.setenv("DEBUNK_TOKEN", "t0k")
    c = client()
    assert c.get("/api/stats").status_code == 401
    assert c.get("/api/stats", headers={"Authorization": "Bearer t0k"}).status_code == 200


def test_api_key_is_never_returned(isolated_home):
    c = client()
    r = c.put("/api/settings/llm", json={"provider": "openai", "api_key": "sk-test-1234567890abcdef"}, headers=H)
    body = r.json()
    assert body["has_key"] and body["key_hint"] == "…cdef"
    assert "sk-test" not in r.text and "sk-test" not in c.get("/api/settings").text
    creds = isolated_home / "credentials.json"
    assert oct(creds.stat().st_mode)[-3:] == "600"
