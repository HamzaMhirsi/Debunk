import json

import pytest
from conftest import advisory

from debunk import db, fix, scan
from debunk.fix import llm
from debunk.fix.extractor import extract, redact
from debunk.fix.manifest import bump, plan_upgrade

# ─── deterministic bumps ────────────────────────────────────────────────────


@pytest.mark.parametrize("fn,text,pkg,eco,want", [
    ("requirements.txt", "Django==3.2.0  # pinned\nPyYAML==5.3\n", "pyyaml", "PyPI", "Django==3.2.0  # pinned\nPyYAML==5.4\n"),
    ("requirements.txt", "requests>=2.0,<3\n", "requests", "PyPI", "requests>=5.4\n"),
    ("package.json", '{\n  "dependencies": {\n    "lodash": "^4.17.15"\n  }\n}\n', "lodash", "npm",
     '{\n  "dependencies": {\n    "lodash": "^5.4"\n  }\n}\n'),
    ("pyproject.toml", '[project]\ndependencies = ["pyyaml>=5.1", "x==1"]\n', "PyYAML", "PyPI",
     '[project]\ndependencies = ["pyyaml>=5.4", "x==1"]\n'),
    ("go.mod", "require (\n\tgolang.org/x/net v0.7.0\n)\n", "golang.org/x/net", "Go", "require (\n\tgolang.org/x/net v5.4\n)\n"),
    ("Cargo.toml", '[dependencies]\nserde = { version = "1.0", features = ["derive"] }\n', "serde", "crates.io",
     '[dependencies]\nserde = { version = "5.4", features = ["derive"] }\n'),
    ("Gemfile", "gem 'rails', '~> 6.1'\n", "rails", "RubyGems", "gem 'rails', '~> 5.4'\n"),
])
def test_bump(fn, text, pkg, eco, want):
    assert bump(text, fn, eco, pkg, "5.4") == want


def test_bump_pom_property():
    pom = ("<properties><log4j.version>2.14.1</log4j.version></properties><dependency><groupId>org.apache.logging.log4j"
           "</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>")
    out = bump(pom, "pom.xml", "Maven", "org.apache.logging.log4j:log4j-core", "2.17.1")
    assert "<log4j.version>2.17.1</log4j.version>" in out and "${log4j.version}" in out


def test_transitive_npm_dep_uses_overrides(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "4.17.1"}}')
    files, cmds, notes = plan_upgrade(str(tmp_path), "package-lock.json", "npm", "qs", "6.7.3")
    assert json.loads(files["package.json"])["overrides"] == {"qs": "6.7.3"}
    assert cmds == ["npm install"]


# ─── extraction & privacy ───────────────────────────────────────────────────

def test_redaction():
    src = 'API_KEY = "abcd1234secret"\nurl = "postgres://admin:hunter2@db:5432/x"\nk = "sk-ant-abcdefghijklmnopqrstuv"\n'
    out = redact(src)
    assert "abcd1234secret" not in out and "hunter2" not in out and "sk-ant-abcdef" not in out
    assert out.count("[REDACTED]") == 3


def test_python_extraction_only_sends_functions_using_the_package(tmp_path):
    (tmp_path / "a.py").write_text(
        'import os\nimport yaml as y\nTOKEN = "topsecretvalue"\n\n'
        "def load(p):\n    return y.load(open(p))\n\n\ndef other():\n    return os.getcwd()\n")
    ext = extract(str(tmp_path), "PyPI", "PyYAML")
    assert len(ext.snippets) == 1
    s = ext.snippets[0]
    assert (s.start, s.end) == (5, 6) and "y.load" in s.code
    assert "topsecretvalue" not in s.code + s.imports and "getcwd" not in s.code


def test_js_extraction(tmp_path):
    (tmp_path / "i.js").write_text(
        "const _ = require('lodash');\nconst fs = require('fs');\n\nfunction merge(a, b) {\n  return _.merge({}, a, b);\n}\n\n"
        "function read(p) {\n  return fs.readFileSync(p);\n}\n")
    ext = extract(str(tmp_path), "npm", "lodash")
    assert [(s.start, s.end) for s in ext.snippets] == [(4, 6)]


# ─── end-to-end with a stubbed model ────────────────────────────────────────

@pytest.fixture
def vuln_project(tmp_path, load):
    load(advisory("GHSA-8q59-q68h-6hv4", "PyPI", "PyYAML", [{"introduced": "0"}, {"fixed": "5.4"}],
                  aliases=["CVE-2020-14343"], severity="CRITICAL",
                  details="Arbitrary code execution via `full_load` / `yaml.load` with FullLoader."))
    proj = tmp_path / "proj"
    (proj / "app").mkdir(parents=True)
    (proj / "requirements.txt").write_text("PyYAML==5.3\n")
    (proj / "app" / "cfg.py").write_text("import yaml\n\n\ndef load(path):\n    with open(path) as fh:\n"
                                         "        return yaml.load(fh)\n")
    p = scan.ensure_project(str(proj))
    scan.scan_project(p["id"])
    return proj, db.one("SELECT id FROM findings")["id"]


def test_propose_and_apply_fix(vuln_project, monkeypatch):
    proj, fid = vuln_project
    sent = {}

    def fake_complete(settings, system, user, max_tokens=16000):
        sent["user"] = user
        return llm.LLMResult(text=json.dumps({
            "assessment": "load() parses untrusted YAML with the unsafe loader.", "exposed": True,
            "edits": [{"snippet": "S1", "reason": "use safe_load",
                       "replacement": "def load(path):\n    with open(path) as fh:\n        return yaml.safe_load(fh)"}],
            "breaking_changes": [], "verify": ["run tests"]}), input_tokens=100, output_tokens=50, model="stub")

    monkeypatch.setattr(llm, "complete", fake_complete)
    fx = fix.propose_fix(fid)
    assert "yaml.load(fh)" in sent["user"] and "PyYAML==5.3" not in sent["user"]
    assert fx["kind"] == "upgrade+code"
    assert "+PyYAML==5.4" in fx["diff"] and "+        return yaml.safe_load(fh)" in fx["diff"]
    assert (proj / "app" / "cfg.py").read_text().count("yaml.load(fh)") == 1  # nothing written yet

    res = fix.apply_fix(fx["id"])
    assert sorted(res["applied"]) == ["app/cfg.py", "requirements.txt"]
    assert "safe_load" in (proj / "app" / "cfg.py").read_text()
    assert (proj / "requirements.txt").read_text() == "PyYAML==5.4\n"
    with pytest.raises(ValueError):
        fix.apply_fix(fx["id"])


def test_apply_refuses_stale_files(vuln_project):
    proj, fid = vuln_project
    fx = fix.propose_fix(fid, use_ai=False)
    (proj / "requirements.txt").write_text("PyYAML==5.3\nrequests==2.0\n")
    with pytest.raises(ValueError, match="changed since"):
        fix.apply_fix(fx["id"])
