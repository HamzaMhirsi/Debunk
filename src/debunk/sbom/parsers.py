"""Manifest and lockfile parsers.

Ported and extended from CyberDebunk's ``github_integration.parsers``.
Lockfiles give exact resolved versions (direct + transitive); manifests give
declared ranges. The scanner prefers lockfile versions when both exist.

Every parser returns a list of ``Component``.
"""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from typing import Callable, Optional

from ..matching import Component

_EXACT_RE = re.compile(r"^\s*v?(\d+(?:\.\d+)*(?:[-.+]?[0-9A-Za-z.\-+]*)?)\s*$")


def floor_version(spec: str) -> Optional[str]:
    """Best-effort 'the version this range most likely resolves to'.

    ``^1.2.3`` / ``~1.2.3`` / ``>=1.2.3`` → ``1.2.3`` (lower bound). Wildcards
    and tags return None. This is a floor, so matches from it are reported
    with lower confidence by the matcher only when it lands in a range.
    """
    if not spec:
        return None
    spec = str(spec).strip().split("||")[0].strip().split(" ")[0]
    spec = re.sub(r"^(\^|~>|~=|~|>=|==|=|v)", "", spec).strip()
    if not spec or not spec[0].isdigit() or "*" in spec or "x" in spec.split("."):
        return None
    return spec


def _comp(eco: str, name: str, version: Optional[str], constraint: Optional[str], manifest: str,
          direct: bool = True) -> Component:
    return Component(ecosystem=eco, name=name.strip(), version=version, constraint=constraint,
                     manifest=manifest, direct=direct)


# ─── Python ─────────────────────────────────────────────────────────────────

_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*(.*)$")


def parse_requirements_txt(content: str, path: str) -> list[Component]:
    out = []
    for raw in content.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line:
            continue
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).strip()
        exact = re.match(r"^===?\s*([^,\s]+)$", spec)
        version = exact.group(1) if exact else None
        out.append(_comp("PyPI", name, version, spec or None, path))
    return out


def _pep508(dep: str, path: str) -> Optional[Component]:
    dep = dep.split(";", 1)[0].strip()
    m = _REQ_RE.match(dep)
    if not m:
        return None
    spec = m.group(3).strip().strip("()")
    exact = re.match(r"^===?\s*([^,\s]+)$", spec)
    return _comp("PyPI", m.group(1), exact.group(1) if exact else None, spec or None, path)


def parse_pyproject_toml(content: str, path: str) -> list[Component]:
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return []
    out: list[Component] = []
    project = data.get("project") or {}
    deps = list(project.get("dependencies") or [])
    for group in (project.get("optional-dependencies") or {}).values():
        deps.extend(group)
    for group in (data.get("dependency-groups") or {}).values():
        deps.extend(d for d in group if isinstance(d, str))
    for d in deps:
        c = _pep508(d, path)
        if c:
            out.append(c)
    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
    for grp in (poetry.get("group") or {}).values():
        tables.append(grp.get("dependencies") or {})
    for table in tables:
        for name, spec in table.items():
            if name.lower() == "python":
                continue
            s = spec.get("version") if isinstance(spec, dict) else spec
            if not isinstance(s, str):
                continue
            exact = re.match(r"^==?\s*(\d[^,\s]*)$", s.strip())
            out.append(_comp("PyPI", name, exact.group(1) if exact else None, s, path))
    return out


def parse_toml_lock(content: str, path: str) -> list[Component]:
    """poetry.lock / uv.lock / pdm.lock — all use [[package]] name+version."""
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return []
    return [_comp("PyPI", p["name"], str(p["version"]), None, path, direct=False)
            for p in data.get("package") or [] if p.get("name") and p.get("version")]


def parse_pipfile_lock(content: str, path: str) -> list[Component]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    out = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            v = (info.get("version") or "").lstrip("=")
            out.append(_comp("PyPI", name, v or None, info.get("version"), path))
    return out


# ─── JavaScript ─────────────────────────────────────────────────────────────

def parse_package_json(content: str, path: str) -> list[Component]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    out = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec)
            if spec.startswith(("file:", "link:", "git", "http", "workspace:", "npm:")):
                continue
            exact = _EXACT_RE.match(spec)
            out.append(_comp("npm", name, exact.group(1) if exact else None, spec, path))
    return out


def parse_package_lock(content: str, path: str) -> list[Component]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    out = []
    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfile v2/v3
        root_deps = set((packages.get("") or {}).get("dependencies", {}) or {}) | set(
            (packages.get("") or {}).get("devDependencies", {}) or {})
        for key, info in packages.items():
            if not key or not info.get("version") or info.get("link"):
                continue
            name = info.get("name") or key.split("node_modules/")[-1]
            direct = key == f"node_modules/{name}" and name in root_deps
            out.append(_comp("npm", name, info["version"], None, path, direct=direct))
        return out

    def walk(deps: dict, direct: bool) -> None:  # lockfile v1
        for name, info in (deps or {}).items():
            if info.get("version"):
                out.append(_comp("npm", name, info["version"], None, path, direct=direct))
            walk(info.get("dependencies") or {}, False)

    walk(data.get("dependencies") or {}, True)
    return out


def parse_yarn_lock(content: str, path: str) -> list[Component]:
    out = []
    current: list[str] = []
    for line in content.splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            current = []
            for spec in line.rstrip(":").split(","):
                spec = spec.strip().strip('"')
                name = spec.rsplit("@", 1)[0] if spec.count("@") > (1 if spec.startswith("@") else 0) else spec
                if name and name not in current:
                    current.append(name)
        elif current:
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m:
                for name in current:
                    out.append(_comp("npm", name, m.group(1), None, path, direct=False))
                current = []
    return out


def parse_pnpm_lock(content: str, path: str) -> list[Component]:
    out, seen = [], set()
    in_packages = False
    for line in content.splitlines():
        if re.match(r"^(packages|snapshots):\s*$", line):
            in_packages = True
            continue
        if in_packages and re.match(r"^\S", line):
            in_packages = False
        if not in_packages:
            continue
        m = re.match(r"^  '?/?(@?[^@\s'(]+)@([0-9][^('\s:]*)", line)
        if m and (m.group(1), m.group(2)) not in seen:
            seen.add((m.group(1), m.group(2)))
            out.append(_comp("npm", m.group(1), m.group(2), None, path, direct=False))
    return out


# ─── Go / Rust / Ruby / PHP / Java / .NET ───────────────────────────────────

def parse_go_mod(content: str, path: str) -> list[Component]:
    out = []
    in_block = False
    for raw in content.splitlines():
        line = raw.split("//", 1)[0].strip()
        indirect = "// indirect" in raw
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):]
        elif not in_block:
            continue
        m = re.match(r"^(\S+)\s+(v\S+)", line)
        if m:
            out.append(_comp("Go", m.group(1), m.group(2).lstrip("v").split("+")[0], m.group(2), path,
                             direct=not indirect))
    return out


def parse_cargo_toml(content: str, path: str) -> list[Component]:
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return []
    out = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, spec in (data.get(section) or {}).items():
            s = spec.get("version") if isinstance(spec, dict) else spec
            if isinstance(spec, dict) and spec.get("package"):
                name = spec["package"]
            if not isinstance(s, str):
                continue
            exact = re.match(r"^=\s*(\d\S*)$", s.strip())
            out.append(_comp("crates.io", name, exact.group(1) if exact else None, s, path))
    return out


def parse_cargo_lock(content: str, path: str) -> list[Component]:
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return []
    return [_comp("crates.io", p["name"], p["version"], None, path, direct=False)
            for p in data.get("package") or [] if p.get("source")]


def parse_gemfile(content: str, path: str) -> list[Component]:
    out = []
    for line in content.splitlines():
        m = re.match(r"""^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?""", line)
        if m:
            spec = m.group(2)
            exact = re.match(r"^=?\s*(\d\S*)$", spec.strip()) if spec else None
            out.append(_comp("RubyGems", m.group(1), exact.group(1) if exact else None, spec, path))
    return out


def parse_gemfile_lock(content: str, path: str) -> list[Component]:
    out = []
    in_specs = False
    for line in content.splitlines():
        if line.strip() == "specs:":
            in_specs = True
            continue
        if in_specs and not line.startswith("  "):
            in_specs = False
        m = re.match(r"^    ([^\s(]+) \(([^)]+)\)$", line) if in_specs else None
        if m:
            out.append(_comp("RubyGems", m.group(1), m.group(2).split("-")[0], None, path, direct=False))
    return out


def parse_composer_json(content: str, path: str) -> list[Component]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    out = []
    for section in ("require", "require-dev"):
        for name, spec in (data.get(section) or {}).items():
            if name == "php" or name.startswith("ext-") or "/" not in name:
                continue
            exact = _EXACT_RE.match(str(spec))
            out.append(_comp("Packagist", name, exact.group(1) if exact else None, str(spec), path))
    return out


def parse_composer_lock(content: str, path: str) -> list[Component]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    return [_comp("Packagist", p["name"], str(p["version"]).lstrip("v"), None, path, direct=False)
            for section in ("packages", "packages-dev") for p in data.get(section) or []
            if p.get("name") and p.get("version")]


def parse_pom_xml(content: str, path: str) -> list[Component]:
    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        return []
    ns = {"m": root.tag.split("}")[0].strip("{")} if root.tag.startswith("{") else {}
    p = "m:" if ns else ""
    props = {}
    props_el = root.find(f"{p}properties", ns)
    if props_el is not None:
        for el in props_el:
            props[el.tag.split("}")[-1]] = (el.text or "").strip()
    proj_ver = root.findtext(f"{p}version", default="", namespaces=ns)
    props.setdefault("project.version", proj_ver)
    out = []
    for dep in root.iter(f"{{{ns['m']}}}dependency" if ns else "dependency"):
        g = dep.findtext(f"{p}groupId", default="", namespaces=ns).strip()
        a = dep.findtext(f"{p}artifactId", default="", namespaces=ns).strip()
        v = dep.findtext(f"{p}version", default="", namespaces=ns).strip()
        v = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), v)
        if not g or not a:
            continue
        version = v if v and "${" not in v and not v.startswith("[") else None
        out.append(_comp("Maven", f"{g}:{a}", version, v or None, path))
    return out


def parse_gradle(content: str, path: str) -> list[Component]:
    out = []
    for m in re.finditer(r"""['"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['"]""", content):
        out.append(_comp("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), m.group(3), path))
    return out


def parse_csproj(content: str, path: str) -> list[Component]:
    out = []
    for m in re.finditer(r'<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', content, re.I):
        exact = _EXACT_RE.match(m.group(2))
        out.append(_comp("NuGet", m.group(1), exact.group(1) if exact else None, m.group(2), path))
    return out


def parse_nuget_lock(content: str, path: str) -> list[Component]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    out = []
    for deps in (data.get("dependencies") or {}).values():
        for name, info in deps.items():
            if info.get("resolved"):
                out.append(_comp("NuGet", name, info["resolved"], info.get("requested"), path,
                                 direct=info.get("type") == "Direct"))
    return out


# ─── Registry ───────────────────────────────────────────────────────────────

Parser = Callable[[str, str], list[Component]]

EXACT_FILES: dict[str, Parser] = {
    "pyproject.toml": parse_pyproject_toml,
    "poetry.lock": parse_toml_lock,
    "uv.lock": parse_toml_lock,
    "pdm.lock": parse_toml_lock,
    "Pipfile.lock": parse_pipfile_lock,
    "package.json": parse_package_json,
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "go.mod": parse_go_mod,
    "Cargo.toml": parse_cargo_toml,
    "Cargo.lock": parse_cargo_lock,
    "Gemfile": parse_gemfile,
    "Gemfile.lock": parse_gemfile_lock,
    "composer.json": parse_composer_json,
    "composer.lock": parse_composer_lock,
    "pom.xml": parse_pom_xml,
    "build.gradle": parse_gradle,
    "build.gradle.kts": parse_gradle,
    "packages.lock.json": parse_nuget_lock,
}

LOCKFILES = {"poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "package-lock.json", "npm-shrinkwrap.json",
             "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json"}


def parser_for(filename: str) -> Optional[Parser]:
    if filename in EXACT_FILES:
        return EXACT_FILES[filename]
    if re.match(r"^requirements.*\.txt$", filename) or filename.endswith(".requirements.txt"):
        return parse_requirements_txt
    if filename.endswith((".csproj", ".fsproj", ".vbproj")):
        return parse_csproj
    return None
