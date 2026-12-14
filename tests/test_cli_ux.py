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
