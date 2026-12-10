"""Skill crystallization (borrowed from GenericAgent: "don't preload skills,
evolve them"): a confirmed case is not just a stored verdict — it is a reusable
diagnostic recipe.

A skill is a markdown file per confirmed case: the trigger signatures, the
verbatim evidence that confirmed it, the root cause, the kernel range it was
seen on, and the deterministic collection commands for the subsystem (from
playbooks.py's whitelist — never model-proposed commands). Skills live under
the data dir as plain files: readable, diffable, git-committable, editable by
hand. They are NOT injected automatically; a confirmed case still drives the
fast path. This module exports them so a diagnosis session can be replayed,
shared between hosts, or reviewed after the fact.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from .knowledge import _connect, resolve_db_path
from .paths import data_dir
from .playbooks import DEEP_BY_SUBSYSTEM


def skills_dir() -> Path:
    return data_dir() / "skills"


def _confirmed_cases(db_path: Path, host: str | None = None) -> list[dict]:
    if not db_path.exists():
        return []
    conn = _connect(db_path)
    try:
        # one row per case; the newest occurrence that carries evidence is
        # attached (a case may have several occurrences, only one is quoted)
        sql = ("SELECT c.id, c.scope_host, c.title, c.subsystem, c.severity, "
               "c.root_cause, c.kernel, c.occurrences, c.last_seen, "
               "c.promoted_via, c.tokens_json, "
               "(SELECT o.evidence_json FROM occurrences o WHERE o.case_id=c.id "
               " AND o.evidence_json != '[]' ORDER BY o.id DESC LIMIT 1) "
               "AS evidence_json FROM cases c WHERE c.status='confirmed'")
        args: list = []
        if host:
            sql += " AND c.scope_host=?"
            args.append(host)
        sql += " ORDER BY c.id"
        rows = conn.execute(sql, args).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def render_skill(case: dict) -> str:
    """One markdown skill: trigger, evidence, cause, collection recipe."""
    subsystem = case.get("subsystem") or ""
    cmds = DEEP_BY_SUBSYSTEM.get(subsystem, [])
    evs = json.loads(case.get("evidence_json") or "[]")[:3]
    tokens = json.loads(case.get("tokens_json") or "[]")[:20]
    title = case.get("title") or f"case #{case.get('id')}"
    lines = [
        f"# Skill: {title}",
        "",
        f"- case: #{case['id']} on host `{case.get('scope_host', '?')}`",
        f"- subsystem: {subsystem or '?'}  severity: {case.get('severity') or '?'}",
        f"- seen {case.get('occurrences', '?')}x (last {case.get('last_seen', '?')})",
        f"- kernel: {case.get('kernel') or 'unknown'}",
        f"- promoted: {case.get('promoted_via') or 'manual'}",
        "",
        "## Root cause",
        str(case.get("root_cause") or "(not recorded)"),
        "",
        "## Trigger signatures",
    ]
    if tokens:
        lines.extend(f"- `{t}`" for t in tokens)
    else:
        lines.append("- (none recorded)")
    lines += ["", "## Verbatim evidence (verified at confirmation)"]
    if evs:
        lines.extend(f"> {q}" for q in evs if q)
    else:
        lines.append("(no evidence stored)")
    lines += ["", "## Collection recipe (whitelist, deterministic)"]
    if cmds:
        lines.extend(f"- `$ {c.cmd}` — {c.why}" for c in cmds[:6])
    else:
        lines.append(f"- (no playbook for subsystem `{subsystem}`)")
    lines += ["", "## Reuse",
              "Re-check this case against a new log before trusting it: a "
              "recurrence is a delta question (what changed since the last "
              "occurrence), not a verdict.", ""]
    return "\n".join(lines)


def _slug(case: dict) -> str:
    title = re.sub(r"[^a-z0-9]+", "-", str(case.get("title") or "").lower())
    return f"case-{case['id']}-{title.strip('-')[:48]}" or f"case-{case['id']}"


def build_skills(db_path: str | Path | None = None, out_dir: str | Path | None = None,
                 host: str | None = None) -> dict:
    """Write one markdown skill per confirmed case; returns a summary."""
    db = Path(db_path) if db_path else resolve_db_path(None)
    out = Path(out_dir) if out_dir else skills_dir()
    cases = _confirmed_cases(db, host)
    written = 0
    if cases:
        out.mkdir(parents=True, exist_ok=True)
        for case in cases:
            path = out / f"{_slug(case)}.md"
            path.write_text(render_skill(case), encoding="utf-8")
            path.chmod(0o600)
            written += 1
    return {"cases": len(cases), "written": written, "dir": str(out)}


def _list(args) -> int:
    db = Path(args.db) if args.db else resolve_db_path(None)
    cases = _confirmed_cases(db, args.host)
    if not cases:
        print("no confirmed cases yet (they auto-promote after 2 verified runs)")
        return 0
    for c in cases:
        print(f"#{c['id']:>4} [{c.get('subsystem') or '?'}/{c.get('severity') or '?'}] "
              f"x{c.get('occurrences', '?')} {str(c.get('title') or '')[:70]}")
    return 0


def _show(args) -> int:
    import sys
    db = Path(args.db) if args.db else resolve_db_path(None)
    cases = _confirmed_cases(db)
    for c in cases:
        if c["id"] == args.id:
            print(render_skill(c))
            return 0
    print(f"case #{args.id} not found or not confirmed", file=sys.stderr)
    return 1


def _build(args) -> int:
    summary = build_skills(args.db, args.out, args.host)
    print(f"skills: {summary['written']}/{summary['cases']} confirmed case(s) "
          f"written to {summary['dir']}")
    return 0


def skills_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="dmesg-agent skills",
        description="export confirmed cases as reusable markdown diagnostic skills")
    parser.add_argument("--db", help="knowledge base path")
    parser.add_argument("--host", help="only this host")
    sub = parser.add_subparsers(dest="cmd", required=True)
    handlers = {}
    for name, fn, help_text in (
            ("list", _list, "list confirmed cases"),
            ("show", _show, "render one case as a skill"),
            ("build", _build, "write skill files for every confirmed case")):
        handlers[name] = fn
        sp = sub.add_parser(name, help=help_text)
        if name == "show":
            sp.add_argument("id", type=int)
        if name == "build":
            sp.add_argument("--out", help="output directory (default: data dir/skills)")
    args = parser.parse_args(argv)
    return handlers[args.cmd](args)
