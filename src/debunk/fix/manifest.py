"""Deterministic dependency upgrades — no AI involved.

Rewrites the version of one package in a manifest, keeping the operator the
project already uses (``^``, ``~``, ``>=``…). Lockfiles are never edited by
hand; we return the package-manager command that regenerates them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from ..matching import normalise_name
from ..sbom.parsers import LOCKFILES

# Which manifest to edit when the finding came from a lockfile.
LOCK_TO_MANIFEST = {
    "package-lock.json": ["package.json"], "npm-shrinkwrap.json": ["package.json"], "yarn.lock": ["package.json"],
    "pnpm-lock.yaml": ["package.json"], "poetry.lock": ["pyproject.toml"], "uv.lock": ["pyproject.toml"],
    "pdm.lock": ["pyproject.toml"], "Pipfile.lock": ["Pipfile"], "Cargo.lock": ["Cargo.toml"],
    "Gemfile.lock": ["Gemfile"], "composer.lock": ["composer.json"], "packages.lock.json": [],
}


def _keep_operator(spec: str, new: str) -> str:
    m = re.match(r"^\s*(\^|~>|~=|~|>=|==|=|v)?", spec or "")
    op = (m.group(1) if m else "") or ""
    if op == "v":
        op = ""
    return f"{op}{new}"


def regen_commands(ecosystem: str, package: str, version: str, lockfile: Optional[str]) -> list[str]:
    lf = Path(lockfile).name if lockfile else ""
    if ecosystem == "npm":
        if lf == "yarn.lock":
            return ["yarn install"]
        if lf == "pnpm-lock.yaml":
            return ["pnpm install"]
        return ["npm install"]
    if ecosystem == "PyPI":
        if lf == "poetry.lock":
            return [f"poetry update {package}"]
        if lf == "uv.lock":
            return [f"uv lock --upgrade-package {package}"]
        if lf == "Pipfile.lock":
            return [f"pipenv update {package}"]
        return [f"pip install -U '{package}>={version}'"]
    if ecosystem == "Go":
        return [f"go get {package}@v{version.lstrip('v')}", "go mod tidy"]
    if ecosystem == "crates.io":
        return [f"cargo update -p {package} --precise {version}"]
    if ecosystem == "RubyGems":
        return [f"bundle update {package}"]
    if ecosystem == "Packagist":
        return [f"composer update {package}"]
    if ecosystem == "NuGet":
        return [f"dotnet add package {package} --version {version}"]
    if ecosystem == "Maven":
        return ["mvn -q dependency:resolve"]
    return []


def bump(text: str, filename: str, ecosystem: str, package: str, new_version: str) -> Optional[str]:
    """Return the new manifest text, or ``None`` if the package isn't declared here."""
    fn = Path(filename).name
    if re.match(r"^requirements.*\.txt$", fn) or fn.endswith(".requirements.txt"):
        return _bump_requirements(text, package, new_version)
    if fn in ("package.json", "composer.json"):
        return _bump_json_deps(text, package, new_version,
                               ("dependencies", "devDependencies", "optionalDependencies", "require", "require-dev"))
    if fn == "pyproject.toml":
        return _bump_pyproject(text, package, new_version)
    if fn == "go.mod":
        pat = re.compile(rf"(^\s*(?:require\s+)?{re.escape(package)}\s+)v[^\s]+", re.M)
        return _sub_once(pat, rf"\g<1>v{new_version.lstrip('v')}", text)
    if fn == "Cargo.toml":
        pat = re.compile(rf'(^\s*{re.escape(package)}\s*=\s*(?:\{{[^}}\n]*?version\s*=\s*)?")([^"]+)(")', re.M)
        return _sub_once(pat, lambda m: m.group(1) + _keep_operator(m.group(2), new_version) + m.group(3), text)
    if fn == "Gemfile":
        pat = re.compile(rf"""(^\s*gem\s+['"]{re.escape(package)}['"])(\s*,\s*['"]([^'"]+)['"])?""", re.M)
        return _sub_once(pat, lambda m: f"{m.group(1)}, '{_gem_op(m.group(3))}{new_version}'", text)
    if fn == "pom.xml":
        return _bump_pom(text, package, new_version)
    if fn.endswith((".csproj", ".fsproj", ".vbproj")):
        pat = re.compile(rf'(<PackageReference\s+Include="{re.escape(package)}"\s+Version=")([^"]+)(")', re.I)
        return _sub_once(pat, rf"\g<1>{new_version}\g<3>", text)
    if fn in ("build.gradle", "build.gradle.kts"):
        g, _, a = package.partition(":")
        pat = re.compile(rf"""(['"]{re.escape(g)}:{re.escape(a)}:)([\w.\-]+)(['"])""")
        return _sub_once(pat, rf"\g<1>{new_version}\g<3>", text)
    return None


def _gem_op(spec: Optional[str]) -> str:
    if spec and spec.strip().startswith("~>"):
        return "~> "
    return ">= " if spec and spec.strip().startswith(">") else ("~> " if spec else ">= ")


def _sub_once(pat: re.Pattern, repl, text: str) -> Optional[str]:
    new, n = pat.subn(repl, text, count=1)
    return new if n else None


def _bump_requirements(text: str, package: str, new: str) -> Optional[str]:
    norm = normalise_name("PyPI", package)
    out, changed = [], False
    for line in text.splitlines(keepends=True):
        m = re.match(r"^(\s*)([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*([=<>!~]=?=?[^;#\s,]*)?([^;#\n]*)(.*)$",
                     line.rstrip("\n"))
        if m and normalise_name("PyPI", m.group(2)) == norm and not changed:
            op_spec = m.group(4) or ""
            op = re.match(r"^([=<>!~]+)", op_spec)
            op_s = op.group(1) if op else "=="
            if op_s in ("<", "<=", "!="):
                op_s = ">="
            rest = m.group(6)
            nl = "\n" if line.endswith("\n") else ""
            out.append(f"{m.group(1)}{m.group(2)}{m.group(3) or ''}{op_s}{new}{(' ' + rest.strip()) if rest.strip() else ''}{nl}")
            changed = True
        else:
            out.append(line)
    return "".join(out) if changed else None


def _bump_json_deps(text: str, package: str, new: str, sections: tuple) -> Optional[str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not any(package in (data.get(s) or {}) for s in sections):
        return None
    # Regex edit (not json.dumps) so formatting and key order are preserved.
    pat = re.compile(rf'("{re.escape(package)}"\s*:\s*")([^"]*)(")')
    return _sub_once(pat, lambda m: m.group(1) + _keep_operator(m.group(2), new) + m.group(3), text)


def _bump_pyproject(text: str, package: str, new: str) -> Optional[str]:
    norm = normalise_name("PyPI", package)
    # PEP 621 / PEP 735 string specs: "name>=1.0", "name[extra]==1.0; marker"
    pat = re.compile(r"""(["'])([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*([=<>!~]=?=?)\s*([^"',;\s]+)([^"']*)\1""")

    def repl(m: re.Match) -> str:
        if normalise_name("PyPI", m.group(2)) != norm:
            return m.group(0)
        op = m.group(4) if m.group(4) in ("==", ">=", "~=", "===") else ">="
        return f"{m.group(1)}{m.group(2)}{m.group(3) or ''}{op}{new}{m.group(6)}{m.group(1)}"

    new_text = pat.sub(repl, text)
    if new_text != text:
        return new_text
    # Poetry: name = "^1.0"  /  name = { version = "^1.0", ... }
    pat2 = re.compile(rf'(^\s*["\']?{re.escape(package)}["\']?\s*=\s*(?:\{{[^}}\n]*?version\s*=\s*)?")([^"]+)(")',
                      re.M | re.I)
    return _sub_once(pat2, lambda m: m.group(1) + _keep_operator(m.group(2), new) + m.group(3), text)


def _bump_pom(text: str, package: str, new: str) -> Optional[str]:
    g, _, a = package.partition(":")
    pat = re.compile(
        rf"(<groupId>\s*{re.escape(g)}\s*</groupId>\s*<artifactId>\s*{re.escape(a)}\s*</artifactId>\s*<version>)"
        r"\s*([^<]+?)\s*(</version>)", re.S)
    m = pat.search(text)
    if not m:
        return None
    current = m.group(2)
    prop = re.match(r"^\$\{([^}]+)\}$", current)
    if prop:  # version comes from a <properties> entry — bump the property instead
        ppat = re.compile(rf"(<{re.escape(prop.group(1))}>)\s*[^<]+?\s*(</{re.escape(prop.group(1))}>)")
        return _sub_once(ppat, rf"\g<1>{new}\g<2>", text)
    return text[:m.start(2)] + new + text[m.end(2):]


def plan_upgrade(project_root: str, manifest: str, ecosystem: str, package: str, new_version: str
                 ) -> tuple[dict[str, str], list[str], list[str]]:
    """Return ({rel_path: new_text}, commands, notes) for an upgrade."""
    root = Path(project_root)
    rel = Path(manifest)
    notes: list[str] = []
    files: dict[str, str] = {}
    targets = [rel]
    lockfile = None
    if rel.name in LOCKFILES:
        lockfile = str(rel)
        targets = [rel.parent / m for m in LOCK_TO_MANIFEST.get(rel.name, [])]
        # requirements files next to the lock as a fallback
        targets += sorted(p.relative_to(root) for p in (root / rel.parent).glob("requirements*.txt")) \
            if ecosystem == "PyPI" else []
    for t in targets:
        p = root / t
        if not p.is_file():
            continue
        new_text = bump(p.read_text(), t.name, ecosystem, package, new_version)
        if new_text and new_text != p.read_text():
            files[str(t)] = new_text
            break
    if not files and ecosystem == "npm" and lockfile:
        # Transitive npm dependency → add an "overrides" entry.
        pj = root / rel.parent / "package.json"
        if pj.is_file():
            try:
                data = json.loads(pj.read_text())
                data.setdefault("overrides", {})[package] = new_version
                files[str(rel.parent / "package.json")] = json.dumps(data, indent=2) + "\n"
                notes.append(f"{package} is a transitive dependency; pinned it via package.json \"overrides\".")
            except json.JSONDecodeError:
                pass
    if not files:
        notes.append(f"{package} is not declared directly in a manifest (transitive dependency). "
                     f"Upgrade the parent package or run the command below.")
    return files, regen_commands(ecosystem, package, new_version, lockfile), notes
