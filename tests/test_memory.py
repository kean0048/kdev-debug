"""Declarative memory: build from outcomes, recall, gate, promote/rollback."""

import json
from types import SimpleNamespace

from dmesg_agent import knowledge, memory
from dmesg_agent.knownissues import KnownIssueStore, classify_text
from dmesg_agent.plugins import memory_cmd

NVME = "[ 1.0] nvme nvme0: I/O 12 timeout, aborting"
NVME2 = "[ 2.0] nvme nvme0: I/O 13 timeout, aborting"


def _seed_case(case_db, host="h1", status="confirmed"):
    result = {
        "summary": "nvme timeout",
        "findings": [{
            "title": "NVMe controller timeout and reset",
            "subsystem": "storage", "severity": "high",
            "root_cause_hypothesis": "controller reset after queue timeout",
            "evidence": [{"line": 1, "quote": NVME}],
            "next_steps": ["update firmware"],
        }],
        "inconclusive_concerns": [], "dismissed_concerns": [],
    }
    knowledge.record_run(case_db, host, result)
    conn = knowledge._connect(case_db)  # noqa: SLF001 - test-level fixture
    try:
        case_id = conn.execute("SELECT id FROM cases").fetchone()[0]
        conn.execute("UPDATE cases SET status=? WHERE id=?", (status, case_id))
        conn.commit()
    finally:
        conn.close()
    return case_id


def test_build_from_cases_and_recall(tmp_path):
    case_db = tmp_path / "knowledge.db"
    mem_db = tmp_path / "memory.db"
    _seed_case(case_db)
    assert memory.build_from_cases(mem_db, case_db) == 1

    # candidates are not used until promoted
    text, hits = memory.recall(mem_db, [NVME2], [(1, 1, "L1")])
    assert text == "" and hits == []
    text, hits = memory.recall(mem_db, [NVME2], [(1, 1, "L1")],
                               include_candidates=True)
    assert hits and "NVMe controller timeout" in text
    assert "Prior root cause" in text

    assert memory.set_status(mem_db, "promoted", action="promote",
                             only_current="candidate") == 1
    text, hits = memory.recall(mem_db, [NVME2], [(1, 1, "L1")])
    assert hits and hits[0]["subsystem"] == "storage"

    st = memory.stats(mem_db)
    assert st["total"] == 1 and st["by_status"]["promoted"] == 1
    rows = memory.list_entries(mem_db, status="promoted")
    assert rows[0]["title"].startswith("NVMe")

    # rollback makes it inactive again
    assert memory.set_status(mem_db, "demoted", action="demote",
                             only_current="promoted") == 1
    assert memory.recall(mem_db, [NVME2], [(1, 1, "L1")])[1] == []


def test_dismissed_cases_are_not_learned(tmp_path):
    case_db = tmp_path / "knowledge.db"
    _seed_case(case_db, status="dismissed")
    assert memory.build_from_cases(tmp_path / "m.db", case_db) == 0


def test_build_from_known_issues(tmp_path):
    known_db = tmp_path / "known.db"
    store = KnownIssueStore(known_db)
    cls = classify_text("", NVME)
    store.upsert(source="lore", source_id="m@x", url="https://lore.example/m@x",
                 title="NVMe timeout after controller reset",
                 classification=cls, root_cause="queue timeout then reset",
                 confidence=0.9, source_date="2026-01-01")
    store.close()
    mem_db = tmp_path / "memory.db"
    assert memory.build_from_known_issues(mem_db, known_db) == 1
    assert memory.build_from_known_issues(mem_db, known_db) == 1  # idempotent
    st = memory.stats(mem_db)
    assert st["total"] == 1 and st["by_status"]["candidate"] == 1


def _payload(detect_rate, evidence_rate, noise, *, runs=None, stable=None):
    payload = {"metrics": {"detect_rate": detect_rate, "evidence_rate": evidence_rate,
                           "dismissal_rate": 1.0, "noise_rate": noise, "cases": 26}}
    if runs:
        payload["runs"] = [{"metrics": r} for r in runs]
    if stable is not None:
        payload["stability"] = {"detected_all": stable, "cases": 26}
    return payload


def test_compare_payloads_uses_conservative_repeat_metrics():
    baseline = _payload(1.0, 1.0, 1.0, runs=[
        {"detect_rate": 1.0, "evidence_rate": 1.0, "dismissal_rate": 1.0, "noise_rate": 1.0},
        {"detect_rate": 1.0, "evidence_rate": 0.96, "dismissal_rate": 1.0, "noise_rate": 1.1},
    ], stable=26)
    candidate = _payload(1.0, 1.0, 1.0, runs=[
        {"detect_rate": 1.0, "evidence_rate": 1.0, "dismissal_rate": 1.0, "noise_rate": 1.0},
        {"detect_rate": 1.0, "evidence_rate": 1.0, "dismissal_rate": 1.0, "noise_rate": 1.0},
    ], stable=26)
    report = memory.compare_payloads(baseline, candidate, noise_tolerance=0.1)
    assert report["baseline"]["evidence"] == 0.96  # worst run
    assert report["passed"] is True

    worse = _payload(0.8, 0.9, 1.3, runs=[
        {"detect_rate": 0.8, "evidence_rate": 0.9, "dismissal_rate": 1.0, "noise_rate": 1.3},
    ], stable=20)
    report = memory.compare_payloads(baseline, worse)
    assert report["passed"] is False
    assert not report["checks"]["detect_not_worse"]
    assert not report["checks"]["noise_within_tolerance"]


def test_compare_payloads_rejects_dead_endpoint_runs():
    # measured: a missing MiniMax key produced an all-MISSED 0/26 payload in
    # four seconds; the gate must refuse to read that as model quality
    healthy = _payload(1.0, 1.0, 1.0)
    dead = {"metrics": {"cases": 26, "detect_rate": 0.0, "evidence_rate": 0.0,
                        "dismissal_rate": 0.0, "noise_rate": 0.0,
                        "llm_error_cases": 26},
            "runs": [{"metrics": {"cases": 26, "detect_rate": 0.0,
                                  "evidence_rate": 0.0, "dismissal_rate": 0.0,
                                  "noise_rate": 0.0, "llm_error_cases": 26}}]}
    report = memory.compare_payloads(healthy, dead)
    assert report["passed"] is False
    assert report["checks"]["candidate_endpoint_ok"] is False
    assert memory.compare_payloads(healthy, healthy)["passed"] is True


def test_memory_command_build_list_promote_demote(tmp_path, capsys):
    case_db = tmp_path / "knowledge.db"
    mem_db = tmp_path / "memory.db"
    _seed_case(case_db)
    assert memory_cmd.memory_main(["--db", str(mem_db), "build",
                                   "--from", "cases", "--case-db", str(case_db),
                                   "--promote"]) == 0
    assert "bootstrap-promoted 1" in capsys.readouterr().out
    assert memory_cmd.memory_main(["--db", str(mem_db), "list"]) == 0
    assert "NVMe" in capsys.readouterr().out
    assert memory_cmd.memory_main(["--db", str(mem_db), "demote"]) == 0
    assert "demoted 1" in capsys.readouterr().out
    assert memory_cmd.memory_main(["--db", str(mem_db), "stats"]) == 0
    assert '"total": 1' in capsys.readouterr().out


def test_memory_command_promote_gate(tmp_path, capsys):
    case_db = tmp_path / "knowledge.db"
    mem_db = tmp_path / "memory.db"
    _seed_case(case_db)
    assert memory_cmd.memory_main(["--db", str(mem_db), "build",
                                   "--from", "cases", "--case-db", str(case_db)]) == 0
    base = tmp_path / "base.json"
    cand = tmp_path / "cand.json"
    base.write_text(json.dumps(_payload(0.9, 1.0, 1.0)), encoding="utf-8")
    cand.write_text(json.dumps(_payload(0.7, 0.9, 1.2)), encoding="utf-8")
    assert memory_cmd.memory_main(["--db", str(mem_db), "promote",
                                   "--baseline", str(base),
                                   "--candidate", str(cand)]) == 1
    assert "gate failed" in capsys.readouterr().err
    cand.write_text(json.dumps(_payload(0.9, 1.0, 1.0)), encoding="utf-8")
    assert memory_cmd.memory_main(["--db", str(mem_db), "promote",
                                   "--baseline", str(base),
                                   "--candidate", str(cand)]) == 0
    assert "gate passed: 1" in capsys.readouterr().out


def test_context_plugin_injects_and_records(tmp_path):
    from dmesg_agent.plugins import context_memory
    case_db = tmp_path / "knowledge.db"
    mem_db = tmp_path / "memory.db"
    _seed_case(case_db)
    memory.build_from_cases(mem_db, case_db)
    memory.set_status(mem_db, "promoted", action="test", only_current="candidate")

    messages = []
    ctx = SimpleNamespace(
        args=SimpleNamespace(no_memory=False, memory_db=str(mem_db)),
        blocks=[SimpleNamespace(start=1, end=1)],
        lines=[NVME2], memory_text="", memory_matches=[], memory_meta={},
        result={"summary": "x"},
        log=lambda *a: messages.append(a),
    )
    context_memory.memory_context(ctx)
    assert ctx.memory_text and ctx.memory_matches
    assert messages and "long-term memory" in messages[-1][1]
    context_memory.memory_trace(ctx)
    assert ctx.result["memory"]["status"] == "matched"


def test_upsert_merges_tokens_and_keeps_richer_core(tmp_path):
    db = tmp_path / "m.db"
    conn = memory._connect(db)  # noqa: SLF001 - store primitive under test
    rich = dict(fp_kind="evidence", fingerprint="abc",
                core={"kind": "struct", "sig": ["nvme", "io-error"]},
                tokens=["nvme", "io-error", "timeout"], subsystem="storage",
                fault_class="nvme", title="t", root_cause="r", observations=3,
                confidence=0.7, status="candidate",
                provenance=[{"source": "case", "case_id": 1}],
                first_seen="2026-01-01", last_seen="2026-02-01")
    memory._upsert(conn, rich)
    sparse = dict(rich, core={"kind": "struct", "sig": ["nvme"]},
                  tokens=["nvme", "reset"],
                  provenance=[{"source": "known-issue:lore", "source_id": "m@x"}],
                  observations=1)
    memory._upsert(conn, sparse)
    conn.commit()
    row = conn.execute("SELECT tokens_json, core_json, observations, "
                       "provenance_json FROM memory").fetchone()
    conn.close()
    assert set(json.loads(row["tokens_json"])) == {"nvme", "io-error", "timeout", "reset"}
    assert json.loads(row["core_json"])["sig"] == ["nvme", "io-error"]
    assert row["observations"] == 3
    assert len(json.loads(row["provenance_json"])) == 2


def test_report_hides_absent_memory_store():
    from dmesg_agent.report import _memory_appendix
    out: list[str] = []
    _memory_appendix(out, {"memory": {"status": "no-store", "store": "/x"}})
    _memory_appendix(out, {"memory": {"status": "disabled"}})
    assert out == []  # optional feature: no nagging when never set up
    _memory_appendix(out, {"memory": {"status": "no-match"}})
    assert any("0 matches" in line for line in out)


def test_memory_subcommands_complete(tmp_path):
    from dmesg_agent.completion import complete
    assert "promote" in complete(["memory", "prom"])
    assert "--db" in complete(["memory", "--d"])


def test_cli_dispatches_memory_command(tmp_path, capsys):
    from dmesg_agent.cli import _run_cli
    db = tmp_path / "empty.db"
    assert _run_cli(["memory", "--db", str(db), "stats"]) == 1
    assert "no memory store" in capsys.readouterr().out


def test_context_plugin_disabled_and_missing(tmp_path):
    from dmesg_agent.plugins import context_memory
    ctx = SimpleNamespace(args=SimpleNamespace(no_memory=True, memory_db=None),
                          blocks=[], lines=[], memory_text="",
                          memory_matches=[], memory_meta={}, result={})
    context_memory.memory_context(ctx)
    assert ctx.memory_meta["status"] == "disabled"

    ctx = SimpleNamespace(args=SimpleNamespace(no_memory=False,
                                               memory_db=str(tmp_path / "none.db")),
                          blocks=[], lines=[], memory_text="",
                          memory_matches=[], memory_meta={}, result={})
    context_memory.memory_context(ctx)
    assert ctx.memory_meta["status"] == "no-store"
