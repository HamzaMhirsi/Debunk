"""Ecosystem-aware version comparison.

Ported from CyberDebunk's ``cve_matching.versions``. A version is always
parsed in the context of an ecosystem: PyPI follows PEP 440, npm / Go / Cargo
/ Packagist follow SemVer, everything else falls back to a numeric tuple.
Using the wrong comparator silently produces wrong answers (``1.10`` vs
``1.1.0``), which is why this module exists.
"""

from __future__ import annotations

import re
from functools import total_ordering
from typing import Optional

_SEMVER_RE = re.compile(
    r"^\s*v?(?P<major>\d+)(?:\.(?P<minor>\d+))?(?:\.(?P<patch>\d+))?"
    r"(?:\.(?P<extra>\d+))?"
    r"(?:[-+~](?P<pre>[0-9A-Za-z.\-+~]+))?\s*$"
)

PEP440_ECOSYSTEMS = {"pypi"}
SEMVER_ECOSYSTEMS = {
    "npm", "crates.io", "go", "packagist", "rubygems", "hex", "pub", "nuget", "swifturl", "github actions",
}


@total_ordering
class ParsedVersion:
    __slots__ = ("_key", "raw")

    def __init__(self, key: tuple, raw: str) -> None:
        self._key = key
        self.raw = raw

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ParsedVersion) and self._key == other._key

    def __lt__(self, other: "ParsedVersion") -> bool:
        return self._key < other._key

    def __hash__(self) -> int:
        return hash(self._key)

    def __repr__(self) -> str:
        return f"ParsedVersion({self.raw!r})"


def _flavour(ecosystem: Optional[str]) -> str:
    eco = (ecosystem or "").lower()
    if eco in PEP440_ECOSYSTEMS:
        return "pep440"
    if eco in SEMVER_ECOSYSTEMS:
        return "semver"
    return "generic"


def parse_version(version: str, ecosystem: Optional[str] = None) -> Optional[ParsedVersion]:
    if not version:
        return None
    version = str(version).strip()
    if _flavour(ecosystem) == "pep440":
        key = _try_pep440(version)
        if key is not None:
            return ParsedVersion(key, version)
    key = _try_semver(version)
    if key is not None:
        return ParsedVersion(key, version)
    key = _generic_tuple(version)
    return ParsedVersion(key, version) if key is not None else None


def compare(a: str, b: str, ecosystem: Optional[str] = None) -> Optional[int]:
    pa, pb = parse_version(a, ecosystem), parse_version(b, ecosystem)
    if pa is None or pb is None:
        return None
    return -1 if pa < pb else (1 if pb < pa else 0)


def in_range(
    version: str,
    *,
    ecosystem: Optional[str] = None,
    introduced: Optional[str] = None,
    fixed: Optional[str] = None,
    last_affected: Optional[str] = None,
) -> Optional[bool]:
    """``True`` if affected, ``False`` if not, ``None`` if undeterminable."""
    pv = parse_version(version, ecosystem)
    if pv is None:
        return None
    if introduced is not None and str(introduced).strip() not in ("", "0"):
        pi = parse_version(introduced, ecosystem)
        if pi is None:
            return None
        if pv < pi:
            return False
    if fixed is not None:
        pf = parse_version(fixed, ecosystem)
        if pf is None:
            return None
        if not (pv < pf):
            return False
    if last_affected is not None:
        pl = parse_version(last_affected, ecosystem)
        if pl is None:
            return None
        if pl < pv:
            return False
    return True


def max_version(versions: list[str], ecosystem: Optional[str] = None) -> Optional[str]:
    parsed = [(parse_version(v, ecosystem), v) for v in versions if v]
    parsed = [p for p in parsed if p[0] is not None]
    if not parsed:
        return None
    return max(parsed, key=lambda p: p[0])[1]


def _try_pep440(version: str):
    try:
        from packaging.version import Version

        return ("0pep440", Version(version))
    except Exception:  # noqa: BLE001
        return None


def _try_semver(version: str):
    m = _SEMVER_RE.match(version)
    if not m:
        return None
    nums = (int(m.group("major")), int(m.group("minor") or 0), int(m.group("patch") or 0),
            int(m.group("extra") or 0))
    pre = m.group("pre") or ""
    # Build metadata after '+' does not affect precedence.
    if "+" in version and pre and version.split("+", 1)[1].startswith(pre):
        pre = ""
    pre = pre.split("+", 1)[0]
    pre_key = ((0,) + tuple(_coerce(p) for p in re.split(r"[.\-]", pre))) if pre else (1,)
    return ("1semver", nums, pre_key)


def _generic_tuple(version: str):
    parts = re.findall(r"\d+", version.split("+", 1)[0].split("-", 1)[0])
    if not parts:
        return None
    return ("2generic", tuple(int(p) for p in parts))


def _coerce(part: str):
    return (0, int(part), "") if part.isdigit() else (1, 0, part)
