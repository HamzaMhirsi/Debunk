import json

from debunk.sbom import from_sbom_file, parse_purl, purl, scan_tree, to_cyclonedx
from debunk.sbom import parsers as P


def names(comps):
    return {(c.ecosystem, c.name, c.version) for c in comps}


def test_requirements():
    got = P.parse_requirements_txt(
        "# c\nDjango==3.2.0\nrequests[socks]>=2.0 ; python_version>'3'\n-e .\nflask\nhttps://x/y.whl\n", "r.txt")
    assert names(got) == {("PyPI", "Django", "3.2.0"), ("PyPI", "requests", None), ("PyPI", "flask", None)}


def test_pyproject_pep621_and_poetry():
    text = """
[project]
dependencies = ["httpx==0.27.0", "fastapi>=0.100"]
[tool.poetry.dependencies]
python = "^3.11"
django = "==4.2.0"
"""
    assert names(P.parse_pyproject_toml(text, "pyproject.toml")) == {
        ("PyPI", "httpx", "0.27.0"), ("PyPI", "fastapi", None), ("PyPI", "django", "4.2.0")}


def test_package_lock_v3_marks_direct():
    lock = {"packages": {"": {"dependencies": {"express": "^4"}},
                         "node_modules/express": {"version": "4.17.1"},
                         "node_modules/express/node_modules/qs": {"version": "6.7.0"},
                         "node_modules/@scope/pkg": {"version": "1.0.0"}}}
    comps = P.parse_package_lock(json.dumps(lock), "package-lock.json")
    by = {c.name: c for c in comps}
    assert by["express"].direct and not by["qs"].direct
    assert by["@scope/pkg"].version == "1.0.0"


def test_yarn_lock():
    text = '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.2.0"\n\nlodash@^4.17.0:\n  version "4.17.15"\n'
    assert names(P.parse_yarn_lock(text, "yarn.lock")) == {("npm", "@babel/core", "7.2.0"), ("npm", "lodash", "4.17.15")}


def test_go_mod():
    text = "module x\n\nrequire (\n\tgolang.org/x/net v0.7.0\n\tgithub.com/a/b v1.2.3 // indirect\n)\nrequire c.io/d v2.0.0+incompatible\n"
    comps = P.parse_go_mod(text, "go.mod")
    assert names(comps) == {("Go", "golang.org/x/net", "0.7.0"), ("Go", "github.com/a/b", "1.2.3"), ("Go", "c.io/d", "2.0.0")}
    assert not next(c for c in comps if c.name == "github.com/a/b").direct


def test_pom_properties():
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><log4j.version>2.14.1</log4j.version></properties>
<dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>
<version>${log4j.version}</version></dependency></dependencies></project>"""
    assert names(P.parse_pom_xml(pom, "pom.xml")) == {("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")}


def test_cargo_gemfile_composer_csproj():
    assert names(P.parse_cargo_lock('[[package]]\nname="serde"\nversion="1.0.0"\nsource="registry"\n', "Cargo.lock")) \
        == {("crates.io", "serde", "1.0.0")}
    assert names(P.parse_gemfile_lock("GEM\n  specs:\n    rails (6.1.0)\n      actionpack (= 6.1.0)\n", "Gemfile.lock")) \
        == {("RubyGems", "rails", "6.1.0")}
    assert names(P.parse_composer_lock('{"packages":[{"name":"guzzlehttp/guzzle","version":"v7.0.0"}]}', "c")) \
        == {("Packagist", "guzzlehttp/guzzle", "7.0.0")}
    assert names(P.parse_csproj('<PackageReference Include="Newtonsoft.Json" Version="12.0.1" />', "a.csproj")) \
        == {("NuGet", "Newtonsoft.Json", "12.0.1")}


def test_scan_tree_prefers_lockfile_and_skips_node_modules(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "^4.17.0"}}')
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"packages": {"": {"dependencies": {"lodash": "^4.17.0"}}, "node_modules/lodash": {"version": "4.17.15"}}}))
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "package.json").write_text('{"dependencies": {"evil": "1.0.0"}}')
    comps = scan_tree(tmp_path)
    assert [(c.name, c.version, c.direct) for c in comps] == [("lodash", "4.17.15", True)]
    assert comps[0].purl == "pkg:npm/lodash@4.17.15"


def test_purl_roundtrip():
    from debunk.matching import Component

    for c in [Component("Maven", "org.apache:commons", "1.0"), Component("npm", "@types/node", "20.1.0"),
              Component("PyPI", "django", "4.2")]:
        back = parse_purl(purl(c))
        assert (back.ecosystem, back.name, back.version) == (c.ecosystem, c.name, c.version)


def test_cyclonedx_export_and_import():
    comps = [{"ecosystem": "npm", "name": "lodash", "version": "4.17.15", "purl": "pkg:npm/lodash@4.17.15",
              "direct": 1, "manifest": "package.json"}]
    findings = [{"vuln_id": "GHSA-x", "ecosystem": "npm", "package": "lodash", "version": "4.17.15",
                 "severity": "HIGH", "cvss_score": 7.2, "fixed_version": "4.17.21", "cve_ids": '["CVE-2021-23337"]',
                 "status": "open", "priority": 50, "kev": 0}]
    bom = to_cyclonedx("demo", comps, findings, "0.1.0")
    assert bom["specVersion"] == "1.5"
    assert bom["vulnerabilities"][0]["affects"] == [{"ref": "pkg:npm/lodash@4.17.15"}]
    assert names(from_sbom_file(bom)) == {("npm", "lodash", "4.17.15")}


def test_scan_tree_exclude(tmp_path):
    for d in ("examples/app", "src", "tests/fixtures"):
        (tmp_path / d).mkdir(parents=True)
    (tmp_path / "requirements.txt").write_text("flask==3.0.0\n")
    (tmp_path / "examples/app/requirements.txt").write_text("django==3.2.0\n")
    (tmp_path / "tests/fixtures/requirements.txt").write_text("pyyaml==5.3\n")
    names = lambda ex: sorted(c.name for c in scan_tree(tmp_path, exclude=ex))  # noqa: E731
    assert names([]) == ["django", "flask", "pyyaml"]
    assert names(["examples"]) == ["flask", "pyyaml"]
    assert names(["examples/", "**/fixtures"]) == ["flask"]
    assert names(["*/requirements.txt"]) == ["flask"]
