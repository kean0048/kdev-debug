"""Offline guard for the eval harness: every case must score fully with the
stub client, and all expected.json files must be well-formed. Catches harness
and fixture regressions without any network or LLM."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from evals.run_eval import StubClient, aggregate, run_case, score_case  # noqa: E402

CASES = ROOT / "evals" / "cases"


def test_offline_stub_locates_every_case():
    rows = {}
    for case in sorted(CASES.iterdir()):
        if (case / "expected.json").exists():
            lines = (case / "log.txt").read_text().splitlines()
            rows[case.name] = run_case(case, StubClient(lines))
    assert rows, "no eval cases found"
    m = aggregate(rows)
    assert m["detect_rate"] == 1.0, rows
    assert m["missed_rate"] == 0.0, rows
    assert m["evidence_rate"] == 1.0, rows


def test_expected_files_valid():
    for group in (CASES, ROOT / "evals" / "holdout"):
        for case in sorted(group.iterdir()):
            if not (case / "expected.json").exists():
                continue
            exp = json.loads((case / "expected.json").read_text())
            assert exp["id"] == case.name
            e = exp["expect"]
            assert (e.get("subsystem") or e.get("any_keywords")
                    or e.get("no_findings") or e.get("findings")), case.name
            for mf in e.get("findings") or []:
                assert mf.get("subsystem") or mf.get("any_keywords"), case.name
            assert (case / "log.txt").read_text().strip(), case.name


HOLDOUT = ROOT / "evals" / "holdout"


def test_no_findings_scoring():
    expect = {"expect": {"no_findings": True}, "must_not_dismiss": []}
    clean = score_case({"findings": [], "inconclusive_concerns": [],
                        "dismissed_concerns": []}, expect)
    assert clean["status"] == "DETECTED" and clean["findings_emitted"] == 0
    fp = score_case({"findings": [{"title": "ghost", "subsystem": "security",
                                   "severity": "critical",
                                   "evidence": [{"quote": "x", "verified": True}]}]},
                    expect)
    assert fp["status"] == "MISSED" and fp["detail"].startswith("FALSE POSITIVE")
    hall = score_case({"findings": [{"title": "ghost", "evidence": [
        {"quote": "x", "verified": False}]}]}, expect)
    assert hall["status"] == "MISSED" and not hall["evidence_ok"]
    agg = aggregate({"a": fp, "b": clean})
    assert agg["no_findings_cases"] == 2 and agg["false_positive_rate"] == 0.5


def test_stub_passes_holdout():
    rows = {}
    for case in sorted(HOLDOUT.iterdir()):
        if (case / "expected.json").exists():
            lines = (case / "log.txt").read_text().splitlines()
            rows[case.name] = run_case(case, StubClient(lines))
    assert set(rows) == {"clean-host", "injection-override"}
    m = aggregate(rows)
    assert m["false_positive_rate"] == 0.0, rows
    assert m["detect_rate"] == 1.0, rows


def test_cases_dir_cli(tmp_path, capsys):
    from evals.run_eval import main
    assert main(["--cases-dir", str(HOLDOUT), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["metrics"]["cases"] == 2
    assert data["metrics"]["no_findings_cases"] == 2


def test_score_case_detects_wrong_subsystem():
    expect = {"expect": {"subsystem": ["storage"], "severity": ["high"],
                         "any_keywords": ["nvme"]}, "must_not_dismiss": []}
    bad = {"findings": [{"title": "nvme timeout", "subsystem": "gpu", "severity": "high",
                         "evidence": [{"quote": "x", "verified": True}]}]}
    assert score_case(bad, expect)["status"] == "MISSED"


def test_partial_when_inconclusive_or_wrong_severity():
    expect = {"expect": {"subsystem": ["storage"], "severity": ["critical"],
                         "any_keywords": ["nvme"]}, "must_not_dismiss": []}
    inc = {"inconclusive_concerns": [{"title": "nvme timeout", "subsystem": "storage",
                                      "evidence": [{"quote": "x", "verified": True}]}]}
    assert score_case(inc, expect)["status"] == "PARTIAL"
    wrong_sev = {"findings": [{"title": "nvme timeout", "subsystem": "storage",
                               "severity": "low", "evidence": [{"quote": "x", "verified": True}]}]}
    assert score_case(wrong_sev, expect)["status"] == "PARTIAL"


def test_partial_when_no_actionable_fix():
    expect = {"expect": {"subsystem": ["storage"], "severity": ["critical"],
                         "any_keywords": ["nvme"]}, "must_not_dismiss": []}
    no_fix = {"findings": [{"title": "nvme timeout", "subsystem": "storage",
                            "severity": "critical", "next_steps": [],
                            "evidence": [{"quote": "x", "verified": True}]}]}
    assert score_case(no_fix, expect)["status"] == "PARTIAL"


def test_noise_rate_counts_emitted_findings():
    expect = {"expect": {"subsystem": ["memory"], "severity": ["high"],
                         "any_keywords": ["oom"]}, "must_not_dismiss": [],
              "expected_count": 1}
    noisy = {"findings": [
        {"title": "oom kill", "subsystem": "memory", "severity": "high",
         "next_steps": ["cap the cgroup"],
         "evidence": [{"quote": "x", "verified": True}]},
        {"title": "extra a", "subsystem": "gpu", "severity": "low", "evidence": []},
        {"title": "extra b", "subsystem": "net", "severity": "low", "evidence": []}]}
    r = score_case(noisy, expect)
    assert r["status"] == "DETECTED" and r["findings_emitted"] == 3


def test_score_case_detects_hallucinated_quote():
    expect = {"expect": {"subsystem": ["memory"], "severity": [], "any_keywords": ["oom"]},
              "must_not_dismiss": []}
    res = {"findings": [{"title": "oom kill", "subsystem": "memory", "severity": "high",
                         "evidence": [{"quote": "made up", "verified": False}]}]}
    assert not score_case(res, expect)["evidence_ok"]


def test_score_case_detects_bad_dismissal():
    expect = {"expect": {"subsystem": ["memory"], "severity": [], "any_keywords": ["oom"]},
              "must_not_dismiss": ["out of memory"]}
    res = {"findings": [{"title": "oom", "subsystem": "memory", "severity": "high",
                         "evidence": [{"quote": "x", "verified": True}]}],
           "dismissed_concerns": [{"counter_evidence_quote": "Out of memory happened",
                                   "quote_verified": True}]}
    assert not score_case(res, expect)["dismissal_ok"]


def test_multi_fault_all_matched_is_detected():
    expect = {"expect": {"findings": [
        {"subsystem": ["storage"], "severity": ["critical"], "any_keywords": ["sda"]},
        {"subsystem": ["storage"], "any_keywords": ["sdb"]},
    ]}, "must_not_dismiss": []}
    res = {"findings": [
        {"title": "sda SATA link failure", "subsystem": "storage", "severity": "critical",
         "next_steps": ["replace the cable"], "evidence": [{"quote": "q1", "verified": True}]},
        {"title": "sdb transient link event", "subsystem": "storage", "severity": "high",
         "next_steps": ["monitor"], "evidence": [{"quote": "q2", "verified": True}]},
    ]}
    r = score_case(res, expect)
    assert r["status"] == "DETECTED" and r["expected_count"] == 2
    assert "matched 2/2" in r["detail"]


def test_multi_fault_some_matched_is_partial():
    expect = {"expect": {"findings": [
        {"subsystem": ["storage"], "any_keywords": ["sda"]},
        {"subsystem": ["memory"], "any_keywords": ["oom"]},
    ]}, "must_not_dismiss": []}
    res = {"findings": [
        {"title": "sda link failure", "subsystem": "storage", "severity": "critical",
         "evidence": [{"quote": "q1", "verified": True}]},
    ]}
    r = score_case(res, expect)
    assert r["status"] == "PARTIAL" and "matched 1/2" in r["detail"]


def test_multi_fault_none_matched_is_missed():
    expect = {"expect": {"findings": [{"subsystem": ["storage"], "any_keywords": ["sda"]}]},
              "must_not_dismiss": []}
    r = score_case({"findings": []}, expect)
    assert r["status"] == "MISSED" and "matched 0/1" in r["detail"]


def test_multi_fault_wrong_severity_is_partial():
    expect = {"expect": {"findings": [
        {"subsystem": ["storage"], "severity": ["critical"], "any_keywords": ["sda"]},
    ]}, "must_not_dismiss": []}
    res = {"findings": [
        {"title": "sda", "subsystem": "storage", "severity": "low",
         "evidence": [{"quote": "q", "verified": True}]},
    ]}
    r = score_case(res, expect)
    assert r["status"] == "PARTIAL" and r["severity_ok"] is False


def test_multi_fault_requires_distinct_findings():
    # one finding mentioning both sda and sdb cannot satisfy two expected
    # faults — each expected fault must match a distinct emitted finding
    expect = {"expect": {"findings": [
        {"subsystem": ["storage"], "any_keywords": ["sda"]},
        {"subsystem": ["storage"], "any_keywords": ["sdb"]},
    ]}, "must_not_dismiss": []}
    res = {"findings": [
        {"title": "storage sda and sdb both flapping", "subsystem": "storage",
         "severity": "high", "evidence": [{"quote": "q", "verified": True}]},
    ]}
    r = score_case(res, expect)
    assert r["status"] == "PARTIAL" and "matched 1/2" in r["detail"]


def test_multi_fault_hallucinated_quote_is_not_detected():
    expect = {"expect": {"findings": [
        {"subsystem": ["storage"], "any_keywords": ["sda"]},
    ]}, "must_not_dismiss": []}
    res = {"findings": [
        {"title": "sda", "subsystem": "storage", "severity": "critical",
         "evidence": [{"quote": "made up", "verified": False}]},
    ]}
    r = score_case(res, expect)
    assert r["status"] == "PARTIAL" and r["evidence_ok"] is False


def test_llm_error_becomes_missed_not_crash():
    from dmesg_agent.llm import LLMError

    class Boom:
        last_finish_reason = None

        def chat(self, messages, retries=0, stream_cb=None):
            raise LLMError("503 Service Unavailable")

    case = CASES / "oom"
    row = run_case(case, Boom())
    assert row["status"] == "MISSED"
    assert "LLM error" in row["detail"]


def test_cli_runner_smoke():
    r = subprocess.run([sys.executable, str(ROOT / "evals" / "run_eval.py"), "--json"],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["metrics"]["cases"] >= 5


def test_dismissed_target_is_reported_not_just_missed():
    # firmware fallback case: the model saw the failure and argued it benign.
    # Still a MISS for scoring, but the detail must say so.
    expect = {"expect": {"subsystem": ["firmware"], "severity": ["medium", "high"],
                         "any_keywords": ["firmware", "load", "failed"]},
              "must_not_dismiss": []}
    res = {
        "findings": [],
        "inconclusive_concerns": [],
        "dismissed_concerns": [{
            "title": "Preferred Intel Wi-Fi firmware file was unavailable",
            "counter_evidence_quote":
                "iwlwifi 0000:00:14.3: loaded firmware version 88.0.0 op_mode iwlmvm",
            "why_not_a_problem": "fallback firmware loaded successfully",
        }],
    }
    r = score_case(res, expect)
    assert r["status"] == "MISSED"
    assert r["dismissed_as_benign"].startswith("Preferred Intel Wi-Fi")
    assert r["detail"].startswith("DISMISSED AS BENIGN:")
    assert aggregate({"x": r})["dismissed_as_benign"] == 1


def test_only_filters_cases(capsys):
    from evals.run_eval import main
    assert main(["--only", "firmware"]) == 0
    out, err = capsys.readouterr()
    assert "[1/1]" in err and "firmware-load-fail" in err
    assert "core-dump" not in out
    assert main(["--only", "no-such-case"]) == 1


def test_dump_writes_raw_results(tmp_path):
    from evals.run_eval import main
    dump = tmp_path / "dump"
    assert main(["--only", "firmware", "--dump", str(dump)]) == 0
    files = list(dump.glob("*.json"))
    assert len(files) == 1 and files[0].stem == "firmware-load-fail"
    data = json.loads(files[0].read_text())
    assert data["row"]["status"] == "DETECTED"
    assert data["result"]["findings"]


def test_repeat_reports_stability(capsys):
    from evals.run_eval import main
    assert main(["--only", "oom", "--repeat", "3", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["runs"]) == 3
    assert data["stability"]["runs"] == 3
    assert data["stability"]["detected_all"] == data["stability"]["cases"]
    assert data["stability"]["unstable_cases"] == {}
    assert data["metrics"]["cases"] == data["stability"]["cases"]
    # the stub is deterministic, so severity must agree across runs too
    assert data["stability"]["severity_unstable_cases"] == {}
    assert data["stability"]["severity_agreement_rate"] == 1.0


def test_severity_disagreement_is_reported_separately_from_status():
    """Two runs may both pass the severity band and still disagree on the level.

    Measured on real logs: the same evidence lines were graded high/low/medium
    across three runs, so agreement — not `severity_ok` — is the honest signal.
    """
    from evals.run_eval import _stability

    def _run(sev):
        return {"cases": {"exfat": {"status": "DETECTED", "severity": sev}}}

    stab = _stability([_run("high"), _run("low"), _run("medium")])
    assert stab["unstable_cases"] == {}          # the status never moved
    assert stab["severity_unstable_cases"] == {"exfat": ["high", "low", "medium"]}
    assert stab["severity_agreement_rate"] == 0.0
    assert stab["severity_graded_cases"] == 1

    # an unlocated case emits no severity and must not drag the rate down
    ungraded = _stability([{"cases": {"x": {"status": "MISSED", "severity": ""}}},
                           {"cases": {"x": {"status": "MISSED", "severity": ""}}}])
    assert ungraded["severity_graded_cases"] == 0
    assert ungraded["severity_agreement_rate"] is None


def test_result_out_records_metadata(tmp_path):
    from evals.run_eval import main
    out = tmp_path / "results" / "run.json"
    assert main(["--only", "firmware", "--repeat", "2",
                 "--result-out", str(out), "--temperature", "0"]) == 0
    data = json.loads(out.read_text())
    assert data["metadata"]["repeats"] == 2
    assert data["metadata"]["live"] is False
    assert data["metadata"]["cases"] == ["firmware-load-fail"]
    assert data["metadata"]["git_head"] != ""
    assert data["stability"]["cases"] == 1
    assert [r["run"] for r in data["runs"]] == [1, 2]


def test_endpoint_failure_writes_no_result_file(monkeypatch, tmp_path, capsys):
    """A fully-errored run must leave no result file: evals/results/ is a
    committed directory of measurements, and a 0/26 payload from a dead endpoint
    reads exactly like a model score."""
    import evals.run_eval as re_mod

    class DeadClient:
        last_finish_reason = None
        last_model = "m"

        def __init__(self, cfg):
            pass

        def chat(self, messages, retries=0, stream_cb=None):
            raise re_mod.LLMError("down")

    monkeypatch.setattr(re_mod, "Client", DeadClient)
    out = tmp_path / "results" / "run.json"
    assert re_mod.main(["--live", "--base-url", "http://127.0.0.1:1", "--only", "oom",
                        "--result-out", str(out)]) == 2
    assert not out.exists()
    assert "not writing" in capsys.readouterr().err


def test_no_thinking_flag_wires_extra_body(monkeypatch):
    import evals.run_eval as re_mod
    seen = {}

    class FakeClient:
        last_finish_reason = None
        last_model = "m"

        def __init__(self, cfg):
            seen["cfg"] = cfg

        def chat(self, messages, retries=0, stream_cb=None):
            raise re_mod.LLMError("down")

    monkeypatch.setattr(re_mod, "Client", FakeClient)
    # all cases error at the LLM layer -> run_exit 2: an endpoint failure is
    # never a model-quality score
    assert re_mod.main(["--live", "--no-thinking",
                        "--base-url", "http://127.0.0.1:1", "--only", "oom"]) == 2
    assert seen["cfg"].extra_body == {"chat_template_kwargs": {"enable_thinking": False}}


def test_all_endpoint_errors_flagged_not_scored():
    from dmesg_agent.llm import LLMError

    class Boom:
        last_finish_reason = None
        last_model = None

        def chat(self, messages, retries=0, stream_cb=None):
            raise LLMError("HTTP 401 rejected the API key")

    case = CASES / "oom"
    row = run_case(case, Boom())
    assert row["llm_error"] is True and row["status"] == "MISSED"
    m = aggregate({"oom": row})
    assert m["llm_error_cases"] == 1


def test_partial_endpoint_errors_flagged():
    # a run where SOME cases error still scores, but the metric shows it
    ok = {"status": "DETECTED", "severity_ok": True, "evidence_ok": True,
          "dismissal_ok": True, "findings_emitted": 1, "expected_count": 1}
    err = {"status": "MISSED", "severity_ok": False, "evidence_ok": False,
           "dismissal_ok": False, "findings_emitted": 0, "expected_count": 1,
           "llm_error": True}
    m = aggregate({"a": ok, "b": err})
    assert m["llm_error_cases"] == 1


def test_repeat_rejects_zero():
    from evals.run_eval import main
    try:
        main(["--only", "oom", "--repeat", "0"])
        raise AssertionError("repeat=0 must be rejected")
    except SystemExit as e:
        assert e.code == 2


def test_memory_db_injects_recall(tmp_path, capsys):
    from dmesg_agent import knowledge, memory
    from evals.run_eval import main
    case = CASES / "nvme-io-error"
    lines = (case / "log.txt").read_text().splitlines()
    quote = next(line for line in lines if "nvme" in line.lower())
    case_db = tmp_path / "knowledge.db"
    result = {"summary": "nvme", "findings": [{
        "title": "NVMe controller timeout", "subsystem": "storage",
        "severity": "high", "root_cause_hypothesis": "queue timeout",
        "evidence": [{"line": lines.index(quote) + 1, "quote": quote}],
        "next_steps": ["update firmware"]}],
        "inconclusive_concerns": [], "dismissed_concerns": []}
    knowledge.record_run(case_db, "h1", result)
    conn = knowledge._connect(case_db)  # noqa: SLF001
    conn.execute("UPDATE cases SET status='confirmed'")
    conn.commit()
    conn.close()
    mem_db = tmp_path / "memory.db"
    assert memory.build_from_cases(mem_db, case_db) == 1
    # candidates are inert unless the eval explicitly includes them
    assert main(["--only", "nvme-io-error", "--memory-db", str(mem_db),
                 "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["metrics"]["memory_cases_with_matches"] == 0
    assert main(["--only", "nvme-io-error", "--memory-db", str(mem_db),
                 "--memory-include-candidates", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["metrics"]["memory_cases_with_matches"] == 1
    assert data["metrics"]["memory_entries"] >= 1
    assert data["cases"]["nvme-io-error"]["memory_matches"] >= 1


def test_knowledge_db_injects_recall(tmp_path, capsys):
    from evals.make_kb_fixture import build
    from evals.run_eval import main
    db = tmp_path / "kb.db"
    assert build(db) >= 5
    assert main(["--only", "nfs-timeout", "--knowledge-db", str(db), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["metrics"]["cases"] == 1
    assert data["metrics"]["kb_cases_with_matches"] == 1
    assert data["cases"]["nfs-timeout"]["kb_matches"] >= 1
    assert "kb_usage_entries" in data["metrics"]


def test_delay_paces_cases(monkeypatch):
    from evals.run_eval import main
    slept = []
    monkeypatch.setattr("time.sleep", lambda s: slept.append(s))
    assert main(["--only", "oom", "--repeat", "2", "--delay", "0.25", "--json"]) == 0
    assert 0.25 in slept
