#!/usr/bin/env python3
"""Known-issue recall audit: does the store surface anything useful per case?

The eval cases are real-signature logs with a known subsystem. For each one the
same recall path as a diagnosis (triage blocks -> classify -> search_multi) runs
against a store, and a match counts as *useful* only if it is topically right
(subsystem in the case's expected subsystems) AND actionable (carries an
extracted root_cause or a fix pointer). No LLM, no network.

    python evals/kb_audit.py [--db PATH] [--cases-dir DIR] [--json]

A store whose useful-recall rate is near zero cannot help diagnosis no matter
how many records it holds; this is the before/after yardstick for changes to
the matching keys (see docs/KNOWLEDGE.md).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dmesg_agent.knownissues import (  # noqa: E402
    KnownIssueStore,
    classify_text,
    default_store_path,
)
from dmesg_agent.triage import find_blocks  # noqa: E402


def _queries(lines: list[str]) -> list[tuple[str, dict]]:
    spans = [(b.start, b.end, f"L{b.start}-{b.end}") for b in find_blocks(lines)]
    if not spans:
        spans = [(1, len(lines), "whole-log")]
    out: list[tuple[str, dict]] = []
    for start, end, tag in spans:
        text = "\n".join(lines[start - 1:end])[:20_000]
        if not text.strip():
            continue
        cls = classify_text("", text)
        core = cls.core or {}
        out.append((tag, dict(
            fingerprint=cls.fingerprint, fault_classes=cls.fault_classes,
            subsystems=cls.subsystems, tokens=cls.tokens,
            templates=cls.templates,
            has_log=cls.has_log,
            has_dev=bool(core.get("dev")), has_codes=bool(core.get("codes")),
            lines=lines[start - 1:end])))
    return out


def _useful(match: dict, want_subs: set[str]) -> bool:
    on_topic = (not want_subs) or match.get("subsystem") in want_subs
    actionable = bool((match.get("root_cause") or "").strip()
                      or (match.get("fix") or {}).get("commit"))
    return on_topic and actionable


def audit(store: KnownIssueStore, cases_dir: Path) -> dict:
    rows = []
    for case in sorted(p for p in cases_dir.iterdir() if (p / "log.txt").exists()):
        lines = (case / "log.txt").read_text().splitlines()
        expect = json.loads((case / "expected.json").read_text()).get("expect", {})
        want = set(expect.get("subsystem") or [])
        queries = _queries(lines)
        matches = store.search_multi(queries, limit=10) if queries else []
        useful = [m for m in matches if _useful(m, want)]
        exact = [m for m in matches if "template" in str(m.get("match", ""))]
        # strong = an unambiguous same-failure signal (template / fingerprint /
        # real token overlap); class-only matches are the precision problem the
        # gate is meant to cut, so keep them out of this count.
        strong = [m for m in matches
                  if "template" in str(m.get("match", ""))
                  or "fingerprint" in str(m.get("match", ""))
                  or float(m.get("similarity") or 0.0) >= 0.20]
        rows.append({
            "case": case.name, "matches": len(matches), "useful": len(useful),
            "template_hits": len(exact), "strong": len(strong),
            "top": (matches[0]["title"][:70] if matches else "")})
    n = len(rows) or 1
    return {
        "cases": len(rows),
        "with_any_match": sum(1 for r in rows if r["matches"]),
        "with_useful_match": sum(1 for r in rows if r["useful"]),
        "with_template_hit": sum(1 for r in rows if r["template_hits"]),
        "with_strong_match": sum(1 for r in rows if r["strong"]),
        "useful_recall_rate": round(
            sum(1 for r in rows if r["useful"]) / n, 3),
        "strong_recall_rate": round(
            sum(1 for r in rows if r["strong"]) / n, 3),
        "rows": rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", default=str(default_store_path()))
    ap.add_argument("--cases-dir", default=str(ROOT / "evals" / "cases"))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not Path(args.db).exists():
        print(f"no store at {args.db}", file=sys.stderr)
        return 2
    with KnownIssueStore(args.db) as store:
        report = audit(store, Path(args.cases_dir))
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    print(f"store: {args.db}")
    print(f"cases: {report['cases']}  any match: {report['with_any_match']}  "
          f"useful (on-topic + actionable): {report['with_useful_match']}  "
          f"strong (tmpl/fp/sim>=0.20): {report['with_strong_match']}  "
          f"template hits: {report['with_template_hit']}  "
          f"useful_recall_rate: {report['useful_recall_rate']}  "
          f"strong_recall_rate: {report['strong_recall_rate']}")
    for r in report["rows"]:
        print(f"  {r['case']:24s} matches={r['matches']:2d} useful={r['useful']:2d} "
              f"strong={r['strong']:2d} tmpl={r['template_hits']:2d}  {r['top']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
