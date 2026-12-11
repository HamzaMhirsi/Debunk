from conftest import advisory

from debunk import db
from debunk.matching import Component, fixed_version_for, match_component, version_status


def test_multi_interval_ranges():
    events = [{"introduced": "1.0"}, {"fixed": "1.4"}, {"introduced": "2.0"}, {"fixed": "2.3"}]
    ranges = [{"type": "ECOSYSTEM", "events": events}]
    assert version_status("1.2", "npm", ranges, []) == "confirmed"
    assert version_status("1.5", "npm", ranges, []) == "not_affected"
    assert version_status("2.1", "npm", ranges, []) == "confirmed"
    assert fixed_version_for("2.1", "npm", ranges) == "2.3"
    assert fixed_version_for("1.2", "npm", ranges) == "1.4"


def test_git_range_is_undetermined_without_versions():
    ranges = [{"type": "GIT", "events": [{"introduced": "abc"}, {"fixed": "def"}]}]
    assert version_status("1.0", "Go", ranges, []) == "undetermined"


def test_pypi_names_are_normalised(load):
    load(advisory("GHSA-aaaa-bbbb-cccc", "PyPI", "Foo_Bar", [{"introduced": "0"}, {"fixed": "2.0"}]))
    ms = match_component(Component("PyPI", "foo.bar", "1.5"))
    assert [m.vuln_id for m in ms] == ["GHSA-aaaa-bbbb-cccc"]
    assert ms[0].fixed_version == "2.0"
    assert match_component(Component("PyPI", "foo-bar", "2.0")) == []


def test_withdrawn_advisories_are_ignored(load):
    a = advisory("GHSA-wwww-wwww-wwww", "npm", "left-pad", [{"introduced": "0"}, {"fixed": "9"}])
    a["withdrawn"] = "2024-02-01T00:00:00Z"
    load(a)
    assert match_component(Component("npm", "left-pad", "1.0.0")) == []


def test_scan_dedupes_ghsa_and_pysec(load, tmp_path):
    from debunk import scan

    ev = [{"introduced": "0"}, {"fixed": "5.4"}]
    load(advisory("GHSA-8q59-q68h-6hv4", "PyPI", "PyYAML", ev, aliases=["CVE-2020-14343"], severity="CRITICAL"),
         advisory("PYSEC-2021-142", "PyPI", "pyyaml", ev, aliases=["CVE-2020-14343", "GHSA-8q59-q68h-6hv4"]))
    (tmp_path / "requirements.txt").write_text("PyYAML==5.3\n")
    p = scan.ensure_project(str(tmp_path))
    summary = scan.scan_project(p["id"])
    assert summary["open"] == 1
    assert db.one("SELECT vuln_id FROM findings")["vuln_id"] == "GHSA-8q59-q68h-6hv4"


def test_unpinned_dependencies_are_skipped_not_flooded(load, tmp_path):
    from debunk import scan

    load(advisory("GHSA-pppp-pppp-pppp", "PyPI", "pillow", [{"introduced": "0"}, {"fixed": "10.0.1"}]))
    (tmp_path / "requirements.txt").write_text("pillow\n")
    p = scan.ensure_project(str(tmp_path))
    s = scan.scan_project(p["id"])
    assert s["open"] == 0 and s["unpinned"] == 1


def test_range_constraint_gives_likely_confidence(load, tmp_path):
    from debunk import scan

    load(advisory("GHSA-rrrr-rrrr-rrrr", "npm", "axios", [{"introduced": "0"}, {"fixed": "0.21.2"}]))
    (tmp_path / "package.json").write_text('{"dependencies": {"axios": "^0.21.0"}}')
    p = scan.ensure_project(str(tmp_path))
    scan.scan_project(p["id"])
    assert db.one("SELECT confidence FROM findings")["confidence"] == "likely"


def test_rescan_marks_disappeared_findings_fixed(load, tmp_path):
    from debunk import scan

    load(advisory("GHSA-ffff-ffff-ffff", "npm", "lodash", [{"introduced": "0"}, {"fixed": "4.17.21"}]))
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}')
    p = scan.ensure_project(str(tmp_path))
    assert scan.scan_project(p["id"])["open"] == 1
    (tmp_path / "package.json").write_text('{"dependencies": {"lodash": "4.17.21"}}')
    assert scan.scan_project(p["id"])["open"] == 0
    assert db.one("SELECT status FROM findings")["status"] == "fixed"


def test_malicious_package_reports_are_critical(load, tmp_path):
    from debunk import scan

    load(advisory("MAL-2026-1", "npm", "evil-pkg", [{"introduced": "0"}], severity=""))
    (tmp_path / "package.json").write_text('{"dependencies": {"evil-pkg": "1.0.0"}}')
    p = scan.ensure_project(str(tmp_path))
    scan.scan_project(p["id"])
    f = db.one("SELECT severity, fixed_version FROM findings")
    assert f == {"severity": "CRITICAL", "fixed_version": None}
