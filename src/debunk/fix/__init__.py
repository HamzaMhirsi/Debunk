"""CVE-driven fix engine.

For one finding it produces a reviewable patch made of up to two parts:

1. **Upgrade** – deterministic manifest bump to the first fixed version
   (no AI, always available when the advisory names a fix).
2. **Code**    – the LLM (your key, your provider) reviews only the snippets
   that use the vulnerable package, against the advisory text, and either
   adapts them to the upgraded API or — when no fixed version exists —
   mitigates the vulnerable usage in place.

Nothing is written to disk until you call :func:`apply_fix`. Applying checks
that the files haven't changed since the proposal and keeps a backup.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import shutil
from datetime import datetime
from pathlib import Path
from typing import Optional

from .. import config, db
from ..versions import max_version
from . import llm
from .extractor import Extraction, advisory_symbols, extract
from .manifest import plan_upgrade

SYSTEM_PROMPT = """You are a senior application-security engineer helping a developer remediate a \
known vulnerability (CVE / GHSA advisory) in their own codebase. You see only the advisory and the \
isolated code snippets that use the affected package — never whole files.

Your job:
1. Decide, for each snippet, whether it uses the vulnerable functionality described in the advisory \
or an API that changes in the upgrade.
2. Only when needed, rewrite the snippet so that it is safe and works with the target version. Keep the \
same scope, indentation, names and style. Make the smallest correct change. Never add new dependencies. \
Never remove functionality silently; if a safe equivalent needs config, add it explicitly.
3. If no upgrade exists, mitigate in code (input validation, safe API variant, disabling the dangerous \
option) and say so.

Reply with ONE JSON object and nothing else:
{
  "assessment": "2-4 sentences: is this codebase actually exposed and why",
  "exposed": true | false | "unknown",
  "edits": [
    {"snippet": "S1", "reason": "why this change", "replacement": "the complete new code for the snippet"}
  ],
  "breaking_changes": ["upgrade notes the developer must know"],
  "verify": ["how to test this fix"]
}
Return an empty "edits" list when no code change is needed. "replacement" must replace the snippet's \
lines exactly (same start and end), so include the full snippet text, not a fragment."""


def _finding(finding_id: int) -> dict:
    f = db.one("SELECT f.*, p.path AS project_path, p.name AS project_name FROM findings f "
               "JOIN projects p ON p.id = f.project_id WHERE f.id = ?", (finding_id,))
    if not f:
        raise ValueError("finding not found")
    # One upgrade should clear every open advisory on this package, not just this one.
    siblings = db.rows("SELECT id, vuln_id, fixed_version FROM findings WHERE project_id=? AND package=? AND "
                       "version=? AND status='open'", (f["project_id"], f["package"], f["version"]))
    fixed = [s["fixed_version"] for s in siblings if s["fixed_version"]]
    f["target_version"] = max_version(fixed, f["ecosystem"]) if fixed else None
    f["resolves"] = [s["vuln_id"] for s in siblings if s["fixed_version"]]
    return f


def _advisory(vuln_id: str) -> dict:
    v = db.one("SELECT * FROM vulns WHERE id = ?", (vuln_id,)) or {"id": vuln_id}
    v["affected"] = db.rows("SELECT ecosystem, name, ranges FROM affected WHERE vuln_id = ?", (vuln_id,))
    return v


def build_payload(finding_id: int) -> dict:
    """Everything that would be sent to the LLM — shown to the user before sending."""
    f = _finding(finding_id)
    adv = _advisory(f["vuln_id"])
    text = f"{adv.get('summary') or ''}\n{adv.get('details') or ''}"
    ext: Extraction = extract(f["project_path"], f["ecosystem"], f["package"], focus=advisory_symbols(text))
    target = f["target_version"]
    ranges = [a for a in adv["affected"] if a["name"].lower() == f["package"].lower()] or adv["affected"][:1]
    lines = [
        f"Advisory: {adv['id']} ({', '.join(json.loads(f['cve_ids'] or '[]')) or 'no CVE alias'})",
        f"Severity: {adv.get('severity')}  CVSS: {adv.get('cvss_score') or 'n/a'}  "
        f"Known exploited (CISA KEV): {'yes' if f['kev'] else 'no'}",
        f"CWE: {', '.join(json.loads(adv.get('cwes') or '[]')) or 'n/a'}",
        f"Summary: {adv.get('summary') or ''}",
        "Details:",
        (adv.get("details") or "")[:6000],
        f"Affected ranges: {ranges[0]['ranges'] if ranges else 'n/a'}",
        "",
        f"Package: {f['package']} ({f['ecosystem']})",
        f"Installed version: {f['version'] or 'unpinned'}",
        (f"Plan: upgrade to {target} (clears {len(f['resolves'])} open advisories on this package). Adapt any code "
         f"that breaks with that version and remove any use of the vulnerable functionality." if target else
         "No fixed version is published. Mitigate the vulnerable usage directly in code."),
        "",
        f"Language: {ext.language}",
    ]
    if not ext.snippets:
        lines.append("No code snippets import this package directly (it may be transitive or used via config).")
    for s in ext.snippets:
        lines += ["", f"### {s.sid} — {s.file} lines {s.start}-{s.end}",
                  "Imports:", "```", s.imports, "```", "Snippet:", "```", s.code, "```"]
    return {
        "finding": {k: f[k] for k in ("id", "vuln_id", "package", "version", "fixed_version", "target_version",
                                      "resolves", "ecosystem", "manifest", "severity")},
        "system": SYSTEM_PROMPT,
        "user": "\n".join(lines),
        "snippets": [s.__dict__ for s in ext.snippets],
        "files_with_imports": ext.files_with_imports,
    }


def _parse_json(text: str) -> dict:
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{[\s\S]*\})\s*```", text)
    if fence:
        text = fence.group(1)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise llm.LLMError("The model did not return JSON")
    try:
        return json.loads(text[start:end + 1])
    except json.JSONDecodeError as e:
        raise llm.LLMError(f"Could not parse the model's JSON: {e}") from e


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _strip_fences(code: str) -> str:
    m = re.match(r"^\s*```[\w+-]*\n([\s\S]*?)\n```\s*$", code)
    return m.group(1) if m else code


def propose_fix(finding_id: int, use_ai: bool = True) -> dict:
    f = _finding(finding_id)
    root = Path(f["project_path"])
    new_files: dict[str, str] = {}
    commands: list[str] = []
    notes: list[str] = []
    kind = []
    tokens = (0, 0)
    provider = model = None
    explanation: dict = {}

    if f["target_version"] and f["manifest"]:
        files, commands, up_notes = plan_upgrade(str(root), f["manifest"], f["ecosystem"], f["package"],
                                                 f["target_version"])
        if len(f["resolves"]) > 1:
            notes.append(f"Upgrading to {f['target_version']} resolves {len(f['resolves'])} open advisories "
                         f"on {f['package']}.")
        new_files.update(files)
        notes += up_notes
        kind.append("upgrade")

    if use_ai:
        settings = config.llm_settings()
        payload = build_payload(finding_id)
        if payload["snippets"]:
            res = llm.complete(settings, payload["system"], payload["user"])
            tokens = (res.input_tokens, res.output_tokens)
            provider, model = settings.provider, res.model
            explanation = _parse_json(res.text)
            by_sid = {s["sid"]: s for s in payload["snippets"]}
            edits_by_file: dict[str, list[tuple[dict, str]]] = {}
            for e in explanation.get("edits") or []:
                s = by_sid.get(e.get("snippet"))
                if not s or not isinstance(e.get("replacement"), str):
                    continue
                edits_by_file.setdefault(s["file"], []).append((s, _strip_fences(e["replacement"])))
            for rel, edits in edits_by_file.items():
                original = new_files.get(rel) or (root / rel).read_text()
                lines = original.splitlines(keepends=True)
                for s, repl in sorted(edits, key=lambda x: x[0]["start"], reverse=True):
                    if "[REDACTED" in repl:
                        notes.append(f"Skipped edit to {rel}:{s['start']} — it touched redacted secrets.")
                        continue
                    nl = "\n" if lines and lines[min(s["end"], len(lines)) - 1].endswith("\n") else ""
                    lines[s["start"] - 1:s["end"]] = [repl.rstrip("\n") + nl]
                new_files[rel] = "".join(lines)
            if edits_by_file:
                kind.append("code" if f["target_version"] else "mitigation")
        else:
            notes.append("No source file imports this package directly, so no code changes were needed.")

    if not new_files and not commands:
        raise ValueError("Nothing to fix automatically: no fixed version and no code using the package was found.")

    diff_parts, file_records = [], {}
    for rel, new_text in new_files.items():
        p = root / rel
        old = p.read_text() if p.exists() else ""
        if old == new_text:
            continue
        diff_parts.append("".join(difflib.unified_diff(old.splitlines(keepends=True), new_text.splitlines(
            keepends=True), fromfile=f"a/{rel}", tofile=f"b/{rel}")))
        file_records[rel] = {"before_sha": _sha(old), "after": new_text}

    explanation.setdefault("notes", [])
    explanation["notes"] += notes
    with db.tx() as conn:
        cur = conn.execute(
            "INSERT INTO fixes(finding_id, kind, provider, model, diff, files, explanation, commands, "
            "input_tokens, output_tokens) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (finding_id, "+".join(kind) or "none", provider, model, "\n".join(diff_parts),
             json.dumps(file_records), json.dumps(explanation), json.dumps(commands), tokens[0], tokens[1]),
        )
        fix_id = cur.lastrowid
    return get_fix(fix_id)


def get_fix(fix_id: int) -> dict:
    fx = db.one("SELECT * FROM fixes WHERE id = ?", (fix_id,))
    if not fx:
        raise ValueError("fix not found")
    fx["explanation"] = db.jload(fx["explanation"], {})
    fx["commands"] = db.jload(fx["commands"], [])
    fx["files"] = sorted(db.jload(fx["files"], {}).keys())
    return fx


def apply_fix(fix_id: int) -> dict:
    fx = db.one("SELECT f.*, p.path AS project_path FROM fixes f JOIN findings fi ON fi.id = f.finding_id "
                "JOIN projects p ON p.id = fi.project_id WHERE f.id = ?", (fix_id,))
    if not fx:
        raise ValueError("fix not found")
    if fx["status"] == "applied":
        raise ValueError("fix already applied")
    root = Path(fx["project_path"]).resolve()
    files = db.jload(fx["files"], {})
    # Safety: refuse paths outside the project and files changed since the proposal.
    for rel, rec in files.items():
        p = (root / rel).resolve()
        if root not in p.parents:
            raise ValueError(f"refusing to write outside the project: {rel}")
        current = p.read_text() if p.exists() else ""
        if _sha(current) != rec["before_sha"]:
            raise ValueError(f"{rel} changed since this fix was proposed — generate a new fix")
    backup = config.home() / "backups" / f"fix-{fix_id}-{datetime.now().strftime('%Y%m%d%H%M%S')}"
    for rel, rec in files.items():
        p = root / rel
        if p.exists():
            (backup / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, backup / rel)
        p.write_text(rec["after"])
    with db.tx() as conn:
        conn.execute("UPDATE fixes SET status='applied' WHERE id=?", (fix_id,))
    return {"applied": sorted(files), "backup": str(backup), "commands": db.jload(fx["commands"], [])}


def reject_fix(fix_id: int) -> None:
    with db.tx() as conn:
        conn.execute("UPDATE fixes SET status='rejected' WHERE id=? AND status='proposed'", (fix_id,))


def latest_fix(finding_id: int) -> Optional[dict]:
    r = db.one("SELECT id FROM fixes WHERE finding_id=? ORDER BY id DESC LIMIT 1", (finding_id,))
    return get_fix(r["id"]) if r else None
