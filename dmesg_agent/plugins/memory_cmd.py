"""`dmesg-agent memory` — build, inspect, promote or roll back declarative memory.

Promotion is the safety gate: candidate entries become active only after an A/B
comparison of two eval result files shows no regression in conservative
detection/evidence/dismissal and no noise inflation.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .. import memory
from ..knowledge import resolve_db_path as case_db_path
from ..knownissues import default_store_path
from . import register


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dmesg-agent memory",
                                     description="declarative long-term memory")
    parser.add_argument("--db", help="memory store path "
                                     "(default: $XDG_DATA_HOME/dmesg-agent/memory.db)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    build = sub.add_parser("build", help="build candidate entries from outcomes")
    build.add_argument("--from", dest="source", choices=("cases", "known-issues", "both"),
                       default="both")
    build.add_argument("--case-db", help="case library path")
    build.add_argument("--known-db", help="known-issue store path")
    build.add_argument("--min-occurrences", type=int, default=1)
    build.add_argument("--min-confidence", type=float, default=0.5)
    build.add_argument("--promote", action="store_true",
                       help="seed as promoted (initial bootstrap; normally use promote)")

    lst = sub.add_parser("list", help="list entries")
    lst.add_argument("--status", choices=("candidate", "promoted", "demoted"))
    lst.add_argument("--limit", type=int, default=30)

    sub.add_parser("stats", help="entry counts by status/subsystem")

    promote = sub.add_parser("promote", help="promote candidates through the A/B gate")
    promote.add_argument("--baseline", metavar="FILE",
                         help="run_eval --result-out without memory")
    promote.add_argument("--candidate", metavar="FILE",
                         help="run_eval --result-out with memory")
    promote.add_argument("--noise-tolerance", type=float, default=0.1)
    promote.add_argument("--force", action="store_true",
                         help="promote without an A/B check (manual bootstrap only)")

    demote = sub.add_parser("demote", help="make promoted entries inactive")
    demote.add_argument("--id", type=int, help="only this entry (default: all)")

    return parser


def _load_payload(path: str) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise memory.MemoryError(f"cannot read eval result {path}: {e}") from e


def memory_main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)
    db = memory.resolve_db_path(args.db)
    try:
        if args.cmd == "build":
            case_db = Path(args.case_db) if args.case_db else case_db_path(None)
            known_db = Path(args.known_db) if args.known_db else default_store_path()
            built = 0
            if args.source in ("cases", "both") and case_db.exists():
                built += memory.build_from_cases(
                    db, case_db, min_occurrences=args.min_occurrences)
            elif args.source in ("cases", "both"):
                print(f"note: no case library at {case_db}", file=sys.stderr)
            if args.source in ("known-issues", "both") and known_db.exists():
                built += memory.build_from_known_issues(
                    db, known_db, min_confidence=args.min_confidence)
            elif args.source in ("known-issues", "both"):
                print(f"note: no known-issue store at {known_db}", file=sys.stderr)
            if not built:
                print("no source entries found — run a diagnosis/case confirm or "
                      "`dmesg-agent learn` first", file=sys.stderr)
                return 1
            if args.promote:
                promoted = memory.set_status(db, "promoted", action="bootstrap",
                                             only_current="candidate")
                print(f"bootstrap-promoted {promoted} entries")
            print(f"memory: {built} source record(s) merged into {db}")
            print(json.dumps(memory.stats(db), ensure_ascii=False, indent=2))
            return 0

        if not db.exists():
            print(f"no memory store at {db} yet — run `dmesg-agent memory build`")
            return 1

        if args.cmd == "stats":
            print(json.dumps(memory.stats(db), ensure_ascii=False, indent=2))
            return 0

        if args.cmd == "list":
            rows = memory.list_entries(db, status=args.status, limit=args.limit)
            if not rows:
                print("(no entries)")
                return 0
            print(f"{'ID':>5}  {'STATUS':<9} {'OCC':>3} {'HITS':>4} {'CONF':>5}  "
                  f"SUBSYSTEM / TITLE")
            for r in rows:
                print(f"{r['id']:>5}  {r['status']:<9} {r['observations']:>3} "
                      f"{r['hits']:>4} {float(r['confidence']):>5.2f}  "
                      f"{r['subsystem'] or '?'} / {str(r['title'])[:90]}")
            return 0

        if args.cmd == "promote":
            if args.force:
                count = memory.set_status(db, "promoted", action="promote-force",
                                          only_current="candidate")
                print(f"forced promotion: {count} candidate(s) → promoted")
                return 0
            if not args.baseline or not args.candidate:
                print("error: promote needs --baseline FILE --candidate FILE "
                      "(or --force for a manual bootstrap)", file=sys.stderr)
                return 2
            report = memory.compare_payloads(
                _load_payload(args.baseline), _load_payload(args.candidate),
                noise_tolerance=args.noise_tolerance)
            print(json.dumps(report, ensure_ascii=False, indent=2))
            if not report["passed"]:
                print("gate failed: candidates stay inactive", file=sys.stderr)
                return 1
            count = memory.set_status(db, "promoted", action="promote",
                                      only_current="candidate")
            print(f"gate passed: {count} candidate(s) → promoted")
            return 0

        if args.cmd == "demote":
            count = memory.set_status(
                db, "demoted", action="demote",
                only_current="promoted", entry_id=args.id)
            if args.id:
                print(f"entry #{args.id}: {'demoted' if count else 'unchanged'}")
            else:
                print(f"demoted {count} promoted entr{'y' if count == 1 else 'ies'}")
            return 0
    except memory.MemoryError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 2


@register("command", name="memory",
          description="declarative long-term memory (build/list/promote/demote)")
def memory_command(argv: list[str]) -> int:
    return memory_main(argv)
