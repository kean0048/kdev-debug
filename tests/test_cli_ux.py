from dmesg_agent.cli import _apply_no_thinking, _run_cli, build_parser
from dmesg_agent.config import LLMConfig
from dmesg_agent.ingest_catalog import resolve_ids, selected_entries
from dmesg_agent.plugins.learn import build_parser as build_learn_parser
from dmesg_agent.plugins.learn import learn


def test_positional_log_path_parses():
    args = build_parser().parse_args(["dmesg.log", "-o", "report.md"])
    assert args.input == "dmesg.log"
    assert args.file is None


def test_learn_short_aliases_map_to_the_same_options():
    args = build_learn_parser().parse_args([
        "--max-mb", "64", "--max-queries", "2", "--since-year", "2024",
        "--only", "iwlwifi", "--extract"])
    assert args.auto_max_mb == 64
    assert args.auto_max_queries == 2
    assert args.auto_since_year == 2024
    assert args.auto_only == ["iwlwifi"]
    assert args.extract is True


def test_only_resolves_prefix_and_substring():
    resolved, unknown = resolve_ids(["iwlwifi"])
    assert {"iwlwifi-firmware", "iwlwifi-be200"} <= resolved
    assert unknown == []
    resolved, unknown = resolve_ids(["nope"])
    assert resolved == set() and unknown == ["nope"]
    assert selected_entries(0, set()) == []


def test_learn_list_prints_catalog_without_network(capsys):
    assert learn(["--list"]) == 0
    out = capsys.readouterr().out
    assert "iwlwifi-firmware" in out and "storage" in out


def test_unknown_command_keeps_helpful_error(capsys):
    assert _run_cli(["definitely-not-a-command-xyz"]) == 2
    assert "unknown command" in capsys.readouterr().err


def test_no_thinking_flag_parses_and_merges_into_extra_body():
    assert build_parser().parse_args(["dmesg.log"]).no_thinking is False
    assert build_parser().parse_args(["dmesg.log", "--no-thinking"]).no_thinking is True

    cfg = LLMConfig()
    cfg.extra_body = {"chat_template_kwargs": {"enable_thinking": True, "tools": False},
                      "top_k": 20}
    _apply_no_thinking(cfg)
    assert cfg.extra_body["chat_template_kwargs"] == {"enable_thinking": False,
                                                      "tools": False}
    assert cfg.extra_body["top_k"] == 20  # other endpoint knobs survive


def test_streamer_shows_meaningful_fields_not_raw_json(capsys):
    import json

    from dmesg_agent.cli import _Streamer
    s = _Streamer("analysis attempt 1")
    raw = json.dumps({
        "summary": "The disk is failing now.",
        "findings": [{"title": "sda link failure", "severity": "high",
                      "root_cause_hypothesis": "bad SATA cable"}],
    })
    for i in range(0, len(raw), 17):
        s.cb(("content", raw[i:i + 17]))
    s.cb(("reasoning", "r" * 4500))
    s.finish()
    err = capsys.readouterr().err
    assert '"summary"' not in err and '"findings"' not in err  # no raw JSON wall
    assert "summary: The disk is failing now." in err
    assert "• [high] sda link failure" in err
    assert "root cause: bad SATA cable" in err
    assert "thinking (4,500 chars)" in err
    assert "answer ready" in err


def test_streamer_quiet_and_flag(capsys):
    from dmesg_agent.cli import _Streamer, build_parser
    s = _Streamer("analysis attempt 1", quiet=True)
    s.cb(("content", '{"summary":"x","findings":[]}'))
    s.finish()
    assert capsys.readouterr().err == ""
    assert build_parser().parse_args(["dmesg.log"]).quiet is False
    assert build_parser().parse_args(["dmesg.log", "--quiet"]).quiet is True


def test_streamer_dedupes_repeated_items_across_retry_passes(capsys):
    import json

    from dmesg_agent.cli import _make_stream_factory
    make = _make_stream_factory()
    payload = json.dumps({"summary": "same conclusion",
                          "findings": [{"title": "sda link failure",
                                        "severity": "high",
                                        "root_cause_hypothesis": "bad cable"}]})
    cb1 = make("three-tier analysis pass 1/2")
    for i in range(0, len(payload), 11):
        cb1(("content", payload[i:i + 11]))
    cb1 = None
    cb2 = make("three-tier analysis pass 2/2")
    for i in range(0, len(payload), 11):
        cb2(("content", payload[i:i + 11]))
    err = capsys.readouterr().err
    assert err.count("• [high] sda link failure") == 1   # not repeated on retry
    assert err.count("root cause: bad cable") == 1
    assert "(same as previous pass)" in err


def test_streamer_prints_each_issue_in_full_as_it_completes(capsys):
    import json

    from dmesg_agent.cli import _Streamer
    first = {"title": "sda link failure", "subsystem": "storage",
             "severity": "high",
             "evidence": [{"line": 12, "quote": "ata1: hard resetting link",
                           "why": "first fault"}],
             "root_cause_hypothesis": "bad SATA cable",
             "causal_chain": "link reset then I/O abort",
             "severity_explanation": "storage failing now",
             "next_steps": ["replace the SATA cable"]}
    second = {"title": "open question", "subsystem": "usb",
              "hypothesis": "loose connector", "verification_question": "check cable"}
    prefix = ('{"summary":"disk trouble","findings":[' + json.dumps(first)[:-1])
    tail = (',"inconclusive_concerns":[' + json.dumps(second)
            + '],"dismissed_concerns":[]}')
    s = _Streamer("analysis pass")
    s.cb(("content", prefix))   # first finding object is not closed yet
    err = capsys.readouterr().err
    assert "sda link failure" not in err
    # close the finding object, but do not finish the outer JSON
    s.cb(("content", "}"))
    err = capsys.readouterr().err
    assert "• [high] sda link failure" in err
    assert "how it was found (evidence):" in err and "ata1: hard resetting link" in err
    assert "root cause: bad SATA cable" in err
    assert "causal chain: link reset then I/O abort" in err
    assert "conclusion: storage failing now" in err
    assert "replace the SATA cable" in err
    assert "answer ready" not in err and "open question" not in err
    # second issue appears as soon as its object closes
    s.cb(("content", tail))
    err = capsys.readouterr().err
    assert "• [open] open question" in err and "subsystem: usb" in err
    assert "hypothesis: loose connector" in err
    s.finish()
