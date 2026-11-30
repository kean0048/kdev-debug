#!/usr/bin/env python3
"""Build a small knowledge DB from the eval cases for KB-recall A/B runs.

Each entry is (case, distilled root cause) built from the case's own log, so
it lands in the same fingerprint space a live diagnosis would search. The
distilled text is illustrative fixture data — a cause statement plus a fix
pointer — written to show what a distilled community record looks like.

Usage:
  python evals/make_kb_fixture.py /tmp/eval-kb.db
  python evals/run_eval.py --live --knowledge-db /tmp/eval-kb.db
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from dmesg_agent.knownissues import KnownIssueStore, classify_text  # noqa: E402

FIXTURES = {
    "nvme-io-error": (
        "NVMe controller keep-alive timeout under heavy IO; the reset recovers "
        "but in-flight reads surface as medium errors. Upstream fix tightens "
        "the timeout in the nvme core.",
        {"upgrade_to": "6.13"}),
    "disk-full": (
        "Application log volume filled the filesystem; ENOSPC rejected writes "
        "and the dependent unit failed.",
        {"workaround": "rotate/prune logs or extend the volume"}),
    "oom": (
        "Cgroup memory limit below the workload working set; the OOM killer "
        "reaped the largest processes.",
        {"workaround": "raise MemoryMax or add swap"}),
    "edac-ue": (
        "Failing DIMM producing uncorrected ECC errors on MC0.",
        {"workaround": "replace the DIMM reported by edac-ctl"}),
    "nfs-timeout": (
        "NFS server became unreachable for ~30s; client retried and recovered. "
        "Check server and network path stability.",
        {"workaround": "tune nfs mount timeo/retrans; verify server health"}),
}


def build(db_path: str | Path) -> int:
    store = KnownIssueStore(db_path)
    try:
        for case, (cause, fix) in FIXTURES.items():
            log = (HERE / "cases" / case / "log.txt").read_text()
            lines = log.splitlines()
            title = next((ln for ln in lines if ln.strip()), case)
            cls = classify_text(title, log)
            store.upsert(source="eval-fixture", source_id=case,
                         url=f"evals/cases/{case}", title=title,
                         classification=cls, fix=fix,
                         source_date="2026-12-01T00:00:00+00:00")
            row = store.get_by_source_id("eval-fixture", case)
            if row is not None and not row.get("extracted"):
                store.set_extraction(
                    row["id"], symptom=case, root_cause=cause, fix=fix,
                    log_snippets=[], confidence=0.8, model="eval-fixture")
        return store.count()
    finally:
        store.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[-2].strip())
        sys.exit(2)
    print(f"wrote {build(sys.argv[1])} fixture record(s) to {sys.argv[1]}")
