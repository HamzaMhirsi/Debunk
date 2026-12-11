"""Find the code that actually uses a vulnerable package.

Ported (simplified) from CyberDebunk's ``dependency_updater.code_extractor``.

Privacy contract: whole files never go to the LLM. Only the functions /
classes that touch the package, plus their import lines, with obvious secrets
redacted. The dashboard shows the exact payload before anything is sent.
"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..sbom import SKIP_DIRS

LANG_BY_ECOSYSTEM = {
    "PyPI": ("python", (".py",)),
    "npm": ("javascript", (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")),
    "Go": ("go", (".go",)),
    "crates.io": ("rust", (".rs",)),
    "RubyGems": ("ruby", (".rb",)),
    "Packagist": ("php", (".php",)),
    "Maven": ("java", (".java", ".kt", ".scala")),
    "NuGet": ("csharp", (".cs", ".fs")),
}

PYPI_IMPORT_ROOTS = {
    "pillow": ("PIL",), "beautifulsoup4": ("bs4",), "pyyaml": ("yaml",), "python-dateutil": ("dateutil",),
    "opencv-python": ("cv2",), "opencv-python-headless": ("cv2",), "psycopg2-binary": ("psycopg2",),
    "scikit-learn": ("sklearn",), "pyjwt": ("jwt",), "python-jose": ("jose",), "pycryptodome": ("Crypto",),
    "protobuf": ("google.protobuf",), "djangorestframework": ("rest_framework",), "pymongo": ("pymongo", "bson"),
    "python-multipart": ("multipart",), "attrs": ("attr", "attrs"), "msgpack-python": ("msgpack",),
}

SECRET_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"""(?i)((?:api[_-]?key|secret|password|passwd|token|auth|private[_-]?key|access[_-]?key)\w*"""
                r"""["']?\s*[:=]\s*)(["'])[^"'\n]{4,}\2"""), r"\1\2[REDACTED]\2"),
    (re.compile(r"(?i)(aws_secret_access_key\s*[=:]\s*)\S+"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_\-]{16,}|sk-ant-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|"
                r"xox[abp]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
     "[REDACTED PRIVATE KEY]"),
    (re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^\s:/@]+:[^\s@/]+@"), r"\1[REDACTED]@"),
]

MAX_FILES = 400
MAX_SNIPPETS = 8
MAX_SNIPPET_LINES = 120


@dataclass
class Snippet:
    sid: str
    file: str
    start: int  # 1-indexed inclusive
    end: int    # 1-indexed inclusive
    code: str
    imports: str
    language: str


@dataclass
class Extraction:
    language: str
    snippets: list[Snippet] = field(default_factory=list)
    files_with_imports: list[str] = field(default_factory=list)


def redact(text: str) -> str:
    for pat, repl in SECRET_RULES:
        text = pat.sub(repl, text)
    return text


# ─── import detection ───────────────────────────────────────────────────────

def _python_roots(package: str) -> set[str]:
    key = package.lower()
    roots = {key.replace("-", "_"), key.replace("-", "_").replace("python_", "")}
    roots.update(r for r in PYPI_IMPORT_ROOTS.get(key, ()))
    return roots


def _js_matches(spec: str, package: str) -> bool:
    spec, pkg = spec.lower(), package.lower()
    if spec.startswith((".", "/")):
        return False
    if pkg.startswith("@types/"):
        pkg = pkg[7:]
    return spec == pkg or spec.startswith(pkg + "/")


def _import_patterns(language: str, package: str) -> list[re.Pattern]:
    name = package.split(":")[-1]
    if language == "javascript":
        return [re.compile(r"""(?:from\s+|require\s*\(\s*|import\s*\(\s*|import\s+)['"]([^'"]+)['"]""")]
    if language == "go":
        return [re.compile(r'"(' + re.escape(package) + r'(?:/[^"]*)?)"')]
    if language == "rust":
        crate = name.replace("-", "_")
        return [re.compile(r"\b(?:use|extern crate)\s+(" + re.escape(crate) + r")\b"),
                re.compile(r"\b(" + re.escape(crate) + r")::")]
    if language == "ruby":
        return [re.compile(r"""require\s+['"](""" + re.escape(name) + r"""[^'"]*)['"]""")]
    if language == "php":
        vendor = package.split("/")[0]
        return [re.compile(r"\buse\s+(\\?" + re.escape(vendor.replace("-", "")) + r"[\w\\]*)", re.I)]
    if language == "java":
        group = package.split(":")[0]
        return [re.compile(r"\bimport\s+(?:static\s+)?(" + re.escape(group) + r"[\w.*]*)")]
    if language == "csharp":
        return [re.compile(r"\busing\s+(" + re.escape(name.split(".")[0]) + r"[\w.]*)")]
    return []


# ─── python (AST) ───────────────────────────────────────────────────────────

def _python_snippets(source: str, path: str, package: str) -> list[Snippet]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    roots = _python_roots(package)
    aliases: set[str] = set()
    import_lines: list[str] = []
    lines = source.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in roots or a.name in roots:
                    aliases.add((a.asname or a.name).split(".")[0])
                    import_lines.append(lines[node.lineno - 1])
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in roots or node.module in roots:
                for a in node.names:
                    aliases.add(a.asname or a.name)
                import_lines.append("\n".join(lines[node.lineno - 1:node.end_lineno]))
    if not aliases:
        return []
    out = []
    candidates = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    # Expand classes into their methods so snippets stay small.
    units = []
    for n in candidates:
        if isinstance(n, ast.ClassDef) and (n.end_lineno - n.lineno) > MAX_SNIPPET_LINES:
            units.extend(m for m in n.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)))
        else:
            units.append(n)
    for n in units:
        names = {x.id for x in ast.walk(n) if isinstance(x, ast.Name)} | {
            x.value.id for x in ast.walk(n) if isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name)}
        if names & aliases:
            start = min([d.lineno for d in getattr(n, "decorator_list", [])] + [n.lineno])
            out.append(_mk(path, lines, start, n.end_lineno, "\n".join(import_lines), "python"))
    # Module-level usage (scripts) — take the import block + first usages.
    if not out:
        for i, line in enumerate(lines, 1):
            if any(re.search(rf"\b{re.escape(a)}\b", line) for a in aliases) and not line.lstrip().startswith(
                    ("import ", "from ")):
                out.append(_mk(path, lines, max(1, i - 5), min(len(lines), i + 10), "\n".join(import_lines),
                               "python"))
                break
    return out


# ─── brace languages (regex + brace matching) ───────────────────────────────

_DEF_RE = re.compile(
    r"^\s*(export\s+)?(default\s+)?(async\s+)?(function\b|class\b|def\b|func\b|fn\b|pub\s+fn\b|impl\b|"
    r"(public|private|protected|internal|static|final|override|suspend|\s)+[\w<>\[\],\s]+\s+\w+\s*\(|"
    r"(const|let|var)\s+\w+\s*=\s*(async\s*)?(\([^)]*\)|\w+)\s*=>|\w+\s*\([^)]*\)\s*\{)"
)


def _block_snippets(source: str, path: str, package: str, language: str) -> list[Snippet]:
    lines = source.splitlines()
    import_idx = []
    bindings: set[str] = set()
    for i, line in enumerate(lines):
        for pat in _import_patterns(language, package):
            for m in pat.finditer(line):
                spec = m.group(1)
                if language == "javascript" and not _js_matches(spec, package):
                    continue
                import_idx.append(i)
                if language == "javascript":
                    bm = re.match(r"\s*(?:import|const|let|var)\s+(.+?)\s*(?:from|=\s*require)", line)
                    if bm:
                        bindings.update(re.findall(r"[A-Za-z_$][\w$]*", bm.group(1)))
                elif language == "go":
                    bindings.add(spec.rstrip("/").split("/")[-1].replace("-", "_"))
                elif language in ("java", "csharp"):
                    bindings.add(spec.rstrip(".*").split(".")[-1])
                else:
                    bindings.add(spec.split("\\")[-1].split("/")[-1])
    if not import_idx:
        return []
    bindings -= {"import", "from", "type", "as", "default", "const", "let", "var", "require"}
    imports = "\n".join(lines[i] for i in sorted(set(import_idx)))
    out: list[Snippet] = []
    covered: set[int] = set(import_idx)
    usage = re.compile(r"\b(" + "|".join(re.escape(b) for b in bindings) + r")\b") if bindings else None
    for i, line in enumerate(lines):
        if i in covered or not usage or not usage.search(line):
            continue
        start = i
        while start > 0 and not _DEF_RE.match(lines[start]) and i - start < 60:
            start -= 1
        if not _DEF_RE.match(lines[start]):
            start = max(0, i - 8)
        end = _block_end(lines, start, language)
        if end - start > MAX_SNIPPET_LINES:
            start, end = max(0, i - 10), min(len(lines) - 1, i + 20)
        out.append(_mk(path, lines, start + 1, end + 1, imports, language))
        covered.update(range(start, end + 1))
        if len(out) >= 4:
            break
    return out


def _block_end(lines: list[str], start: int, language: str) -> int:
    if language == "ruby":
        depth = 0
        for j in range(start, len(lines)):
            s = lines[j].strip()
            if re.match(r"^(def|class|module|do\b|if|unless|case|begin)\b", s) or s.endswith(" do") or " do |" in s:
                depth += 1
            if s == "end" or s.startswith("end "):
                depth -= 1
                if depth <= 0:
                    return j
        return min(len(lines) - 1, start + 30)
    depth, opened = 0, False
    for j in range(start, len(lines)):
        code = re.sub(r"(['\"`]).*?\1", "", lines[j])
        for ch in code:
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
        if opened and depth <= 0:
            return j
        if not opened and j - start > 3 and lines[j].rstrip().endswith(";"):
            return j
    return min(len(lines) - 1, start + 30)


def _mk(path: str, lines: list[str], start: int, end: int, imports: str, language: str) -> Snippet:
    return Snippet(sid="", file=path, start=start, end=end, code="\n".join(lines[start - 1:end]),
                   imports=imports, language=language)


# ─── public API ─────────────────────────────────────────────────────────────

def extract(project_root: str, ecosystem: str, package: str, focus: Optional[list[str]] = None) -> Extraction:
    language, exts = LANG_BY_ECOSYSTEM.get(ecosystem, ("", ()))
    result = Extraction(language=language)
    if not language:
        return result
    root = Path(project_root)
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if not fn.endswith(exts):
                continue
            scanned += 1
            if scanned > MAX_FILES * 10:
                break
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size > 512 * 1024:
                    continue
                src = p.read_text(errors="replace")
            except OSError:
                continue
            rel = str(p.relative_to(root))
            if language == "python":
                found = _python_snippets(src, rel, package)
            else:
                found = _block_snippets(src, rel, package, language)
            if found:
                result.files_with_imports.append(rel)
                result.snippets.extend(found)
    # Prioritise snippets that mention symbols from the advisory text.
    if focus:
        focus_re = re.compile("|".join(re.escape(f) for f in focus if len(f) > 3), re.I) if any(
            len(f) > 3 for f in focus) else None
        if focus_re:
            result.snippets.sort(key=lambda s: 0 if focus_re.search(s.code) else 1)
    result.snippets = result.snippets[:MAX_SNIPPETS]
    for i, s in enumerate(result.snippets, 1):
        s.sid = f"S{i}"
        s.code = redact(s.code)
        s.imports = redact(s.imports)
    return result


def advisory_symbols(text: str) -> list[str]:
    """Function / class names an advisory mentions, e.g. ``yaml.load`` or ``merge()``."""
    found = set(re.findall(r"`([A-Za-z_][\w.]*)(?:\(\))?`", text or ""))
    found.update(re.findall(r"\b([A-Za-z_][\w]*(?:\.[A-Za-z_]\w*)+)\(", text or ""))
    found.update(re.findall(r"\b([a-z_][A-Za-z0-9_]{3,})\(\)", text or ""))
    return sorted(found)[:20]
