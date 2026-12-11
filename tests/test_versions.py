import pytest

from debunk.feeds.cvss import score_v3
from debunk.versions import compare, in_range, max_version


@pytest.mark.parametrize("a,b,eco,want", [
    ("1.10.0", "1.9.0", "npm", 1),         # not lexicographic
    ("1.10", "1.1.0", "PyPI", 1),
    ("2.0.0-rc.1", "2.0.0", "npm", -1),    # pre-release sorts first
    ("1.0.0a1", "1.0.0", "PyPI", -1),
    ("1.0.dev1", "1.0a1", "PyPI", -1),
    ("1.0.post1", "1.0", "PyPI", 1),
    ("v1.2.3", "1.2.3", "Go", 0),
    ("1.2.3+build.5", "1.2.3", "npm", 0),  # build metadata ignored
    ("2.14.1", "2.15.0", "Maven", -1),
])
def test_compare(a, b, eco, want):
    assert compare(a, b, eco) == want


def test_in_range():
    assert in_range("2.14.1", ecosystem="Maven", introduced="2.0", fixed="2.15.0") is True
    assert in_range("2.15.0", ecosystem="Maven", introduced="2.0", fixed="2.15.0") is False
    assert in_range("1.9", ecosystem="Maven", introduced="2.0", fixed="2.15.0") is False
    assert in_range("3.0.0", ecosystem="npm", introduced="0", last_affected="3.0.0") is True
    assert in_range("not-a-version", ecosystem="npm", fixed="1.0") is None


def test_max_version():
    assert max_version(["3.2.14", "4.2.26", "3.2.5", "5.2.17"], "PyPI") == "5.2.17"


def test_cvss_v31_scores():
    assert score_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0   # log4shell
    assert score_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert score_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N") == 5.4
    assert score_v3("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N") == 0.0
