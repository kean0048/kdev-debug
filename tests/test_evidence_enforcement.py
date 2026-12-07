"""Verification must have teeth: an unverified conclusion is never a conclusion.

Covers the reverse-containment bypass, multi-line quotes, null evidence, the
demotion of unverified findings/dismissals, the CLI exit code and the fact that
deep collection never merges a verdict that failed validation.
"""

import json

from dmesg_agent import cli
from dmesg_agent import plugins as pf
from dmesg_agent.analyze import deep_dive, run_analysis, validate_analysis
from dmesg_agent.collectors.base import RawBundle
from dmesg_agent.executors import ExecResult
from dmesg_agent.verify import enforce_verification, verify_result

LOG = [
    "[ 2345.679000] Out of memory: Killed process 12345 (chrome) total-vm:12345678kB",
    "[ 2345.679050] oom_kill_process: 2418 callbacks suppressed",
    "[ 3456.789012] nvme nvme0: I/O 12 (QID 1) Q 0x0 timeout, reset controller",
]
OOM = "Out of memory: Killed process 12345 (chrome) total-vm:12345678kB"


# --------------------------------------------------------------- matching

def test_real_line_embedded_in_fabricated_sentence_is_not_evidence():
    """The old reverse containment accepted any sentence wrapping a real line."""
    quote = ("the kernel silently corrupted the page cache and then reported "
             f"{OOM} before the disk failed")
    result = {"findings": [{"title": "t", "evidence": [{"line": 1, "quote": quote}]}]}
    summary = verify_result(result, LOG)
    assert summary.passed == 0 and summary.total == 1
    assert result["findings"][0]["evidence"][0]["verified"] is False


def test_quote_may_still_be_a_fragment_of_a_real_line():
    result = {"findings": [{"title": "t", "evidence": [
        {"line": 1, "quote": "Out of memory: Killed process 12345"}]}]}
    assert verify_result(result, LOG).passed == 1


def test_quote_spanning_two_consecutive_lines_verifies():
    result = {"findings": [{"title": "t", "evidence": [
        {"line": 1, "quote": f"{OOM} oom_kill_process: 2418 callbacks suppressed"}]}]}
    summary = verify_result(result, LOG)
    ev = result["findings"][0]["evidence"][0]
    assert summary.passed == 1 and ev["verified"] is True


def test_quote_spanning_non_adjacent_lines_does_not_verify():
    result = {"findings": [{"title": "t", "evidence": [
        {"line": 1, "quote": f"{OOM} nvme nvme0: I/O 12"}]}]}
    assert verify_result(result, LOG).passed == 0


def test_null_evidence_does_not_crash():
    result = {"findings": [{"title": "t", "evidence": None}],
              "inconclusive_concerns": [{"title": "c", "evidence": None}],
              "dismissed_concerns": [{"title": "d", "counter_evidence_quote": None}]}
    summary = verify_result(result, LOG)
    assert summary.total == 1 and summary.passed == 0
    assert result["findings"][0]["evidence_verified"] is False


# --------------------------------------------------------------- enforcement

def test_unverified_finding_is_demoted_to_an_open_question():
    result = {
        "findings": [
            {"title": "invented", "subsystem": "memory", "severity": "critical",
             "root_cause_hypothesis": "made up", "evidence": [{"quote": "no such line"}]},
            {"title": "real", "subsystem": "memory", "severity": "high",
             "evidence": [{"quote": OOM}]},
        ],
        "inconclusive_concerns": [],
        "dismissed_concerns": [],
    }
    verify_result(result, LOG)
    counts = enforce_verification(result)
    assert counts == {"demoted_findings": 1, "reverted_dismissals": 0}
    assert [f["title"] for f in result["findings"]] == ["real"]
    demoted = result["inconclusive_concerns"][0]
    assert demoted["title"] == "invented" and demoted["unverified"] == "finding"
    assert demoted["estimated_severity"] == "critical"
    assert result["verification"]["demoted_findings"] == 1


def test_unverified_dismissal_is_reverted():
    result = {"findings": [], "inconclusive_concerns": [],
              "dismissed_concerns": [{"title": "i8042", "counter_evidence_quote": "not in the log"}]}
    verify_result(result, LOG)
    enforce_verification(result)
    assert result["dismissed_concerns"] == []
    assert result["inconclusive_concerns"][0]["unverified"] == "dismissal"


def test_verified_conclusions_are_left_alone():
    result = {"findings": [{"title": "real", "evidence": [{"quote": OOM}]}],
              "inconclusive_concerns": [], "dismissed_concerns": []}
    verify_result(result, LOG)
    assert enforce_verification(result) == {"demoted_findings": 0, "reverted_dismissals": 0}
    assert len(result["findings"]) == 1


# --------------------------------------------------------------- analysis

class FakeClient:
    last_finish_reason = None

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def chat(self, messages, stream_cb=None):
        self.calls.append(messages)
        return self.answers.pop(0) if self.answers else json.dumps({"error": "no more answers"})


class FakeExecutor:
    name, can_collect = "fake", True

    def __init__(self, outs=None):
        self.outs = outs or {}

    def run(self, cmd, sudo=False, timeout=30):
        return ExecResult(ok=True, out=self.outs.get(cmd, ""))

    def close(self):
        pass


def test_validation_errors_are_reported_when_the_retry_is_exhausted():
    bad = json.dumps({"summary": "x", "findings": [{"title": "t", "evidence": [{"quote": "nope"}]}],
                      "inconclusive_concerns": [], "dismissed_concerns": []})
    result, _ = run_analysis(FakeClient([bad, bad]), RawBundle(dmesg_text=""),
                             "", "", LOG, retries=1)
    assert result["validation_errors"]
    assert any("not found verbatim" in e for e in result["validation_errors"])


def test_clean_result_carries_no_validation_errors():
    good = json.dumps({"summary": "ok", "findings": [], "inconclusive_concerns": [],
                       "dismissed_concerns": []})
    result, _ = run_analysis(FakeClient([good]), RawBundle(dmesg_text=""), "", "", LOG)
    assert "validation_errors" not in result


def test_out_of_range_line_number_fails_validation():
    r = {"summary": "ok", "inconclusive_concerns": [],
         "findings": [{"title": "t", "severity": "high", "next_steps": ["x"],
                       "evidence": [{"line": 999, "quote": OOM}]}],
         "dismissed_concerns": []}
    assert any("outside the" in e for e in validate_analysis(r, LOG))


def test_deep_dive_never_merges_a_verdict_that_failed_validation():
    """A confident verdict quoting a line that is not in the corpus is discarded."""
    concern = {"title": "NVMe failure?", "subsystem": "storage", "estimated_severity": "high",
               "signal_reason": "timeout", "hypothesis": "failing ssd",
               "evidence": [{"quote": "nvme nvme0: I/O 12 (QID 1) Q 0x0 timeout, reset controller"}],
               "verification_question": "need smartctl"}
    hallucinated = {"verdict": "confirmed", "reason": "trust me",
                    "updated_root_cause": "fabricated", "updated_severity": "critical",
                    "evidence": [{"quote": "smartctl says the drive is dead"}],
                    "next_steps": ["replace the disk"]}
    result = {"findings": [], "inconclusive_concerns": [concern], "dismissed_concerns": []}
    out, _ = deep_dive(FakeClient([json.dumps(hallucinated), json.dumps(hallucinated)]),
                       FakeExecutor(), result, LOG, RawBundle(dmesg_text="", source="fake"))
    assert out["findings"] == []
    assert len(out["inconclusive_concerns"]) == 1  # kept open, not confirmed
    assert out["deep_dive_summary"]["skipped"] == 1


def test_deep_dive_dismissal_without_a_quote_stays_open():
    concern = {"title": "NVMe failure?", "subsystem": "storage", "estimated_severity": "high",
               "signal_reason": "timeout", "hypothesis": "failing ssd",
               "evidence": [{"quote": "nvme nvme0: I/O 12 (QID 1) Q 0x0 timeout, reset controller"}],
               "verification_question": "need smartctl"}
    verdict = {"verdict": "inconclusive", "reason": "nothing conclusive", "evidence": [],
               "next_steps": []}
    result = {"findings": [], "inconclusive_concerns": [concern], "dismissed_concerns": []}
    out, _ = deep_dive(FakeClient([json.dumps(verdict)]), FakeExecutor(), result, LOG,
                       RawBundle(dmesg_text="", source="fake"))
    assert out["dismissed_concerns"] == []
    assert len(out["inconclusive_concerns"]) == 1


# --------------------------------------------------------------- CLI

def _patch_core(monkeypatch, result):
    monkeypatch.setattr(cli.plugin_framework, "load_plugins", lambda: pf.Registry())
    monkeypatch.setattr(cli, "run_analysis", lambda *a, **kw: (result, json.dumps(result)))


def test_cli_exits_5_when_a_finding_is_demoted(monkeypatch, tmp_path, capsys):
    from pathlib import Path
    sample = Path(__file__).resolve().parent / "data" / "sample_dmesg.txt"
    result = {"summary": "ok", "dismissed_concerns": [], "inconclusive_concerns": [],
              "findings": [{"title": "invented", "subsystem": "memory", "severity": "critical",
                            "evidence": [{"quote": "this line is not in the log"}],
                            "next_steps": ["do something"]}]}
    _patch_core(monkeypatch, result)
    code = cli.main(["--file", str(sample), "--no-knowledge",
                     "--base-url", "http://127.0.0.1:9", "--json"])
    assert code == 5
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"] == []
    assert payload["inconclusive_concerns"][0]["unverified"] == "finding"


def test_cli_exits_0_when_everything_verifies(monkeypatch, capsys):
    from pathlib import Path
    sample = Path(__file__).resolve().parent / "data" / "sample_dmesg.txt"
    quote = "Out of memory: Killed process 12345 (chrome) total-vm:12345678kB"
    result = {"summary": "ok", "dismissed_concerns": [], "inconclusive_concerns": [],
              "findings": [{"title": "OOM", "subsystem": "memory", "severity": "high",
                            "evidence": [{"quote": quote}], "next_steps": ["add memory"]}]}
    _patch_core(monkeypatch, result)
    assert cli.main(["--file", str(sample), "--no-knowledge",
                     "--base-url", "http://127.0.0.1:9", "--json"]) == 0


def test_cli_refuses_to_run_without_an_endpoint(monkeypatch, tmp_path, capsys):
    """No default endpoint: a run must never guess where to send the log."""
    from pathlib import Path
    sample = Path(__file__).resolve().parent / "data" / "sample_dmesg.txt"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    for var in ("OPENAI_BASE_URL", "DMESG_AGENT_BASE_URL", "DMESG_AGENT_PROVIDER",
                "ANTHROPIC_BASE_URL"):
        monkeypatch.delenv(var, raising=False)
    result = {"summary": "ok", "findings": [], "inconclusive_concerns": [],
              "dismissed_concerns": []}
    _patch_core(monkeypatch, result)
    assert cli.main(["--file", str(sample), "--no-knowledge"]) == 2
    assert "no LLM endpoint configured" in capsys.readouterr().err


def test_archive_never_stores_the_api_key():
    from dmesg_agent.archive import build_archive
    from dmesg_agent.collectors.base import RawBundle
    payload = build_archive(run_uuid="u", host="h", bundle=RawBundle(dmesg_text=""),
                            blocks=[], blocks_text="",
                            argv=["--api-key", "sk-secret", "--file", "x.log",
                                  "--ssh-password=pw"])
    assert "sk-secret" not in json.dumps(payload)
    assert "pw" not in payload["argv"]
    assert payload["argv"][:2] == ["--api-key", "***"]
