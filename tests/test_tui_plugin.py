"""The `tui` command plugin: pure layout asserted at fixed widths, and the
child-process lifecycle driven through an injected fake runner (no real
subprocess, no network — the same hook the web plugin's tests use)."""

import json
import re

from dmesg_agent import plugins as pf
from dmesg_agent.plugins import tui as tui_pkg
from dmesg_agent.plugins.tui import run as run_mod
from dmesg_agent.plugins.tui import view

META = {"source": "dmesg.log", "kernel": "6.12.0", "distro": "Debian 13",
        "host": "abc123def456", "model": "qwen4-test", "base_url": "http://x/v1",
        "max_tokens": 32768, "thinking": "off"}
RESULT = {"summary": "s",
          "findings": [{"title": "exFAT volume was not properly unmounted",
                        "severity": "high", "subsystem": "storage",
                        "evidence": [{"quote": "a", "verified": True, "line": 1},
                                     {"quote": "b", "verified": False, "line": 2}],
                        "next_steps": ["run fsck"]}],
          "inconclusive_concerns": [], "dismissed_concerns": [],
          "facts": [{"kind": "unclean-mount", "key": "sda1", "value": "v", "line": 1}],
          "verification": {"demoted_findings": 0, "reverted_dismissals": 0}}
STAGES = {"1/5": "reading dmesg.log", "2/5": "triage: 7 suspect blocks",
          "3/5": "prefetched 4 blocks", "4/5": "LLM three-tier analysis",
          "5/5": "evidence check 1/2 verified"}


def test_render_view_fixed_width():
    frame = view.render_view(RESULT, META, dict(STAGES), 356.0, 120, False)
    assert "\x1b" not in frame
    lines = frame.splitlines()
    assert all(len(line) <= 120 for line in lines)
    assert lines[0].startswith("✓ [1/5] reading dmesg.log") and "Context" in lines[0]
    assert "· [3.5] context" in frame
    assert "▶ [5/5] evidence check 1/2 verified" in frame
    assert "✓ 1  🟠 high     storage" in frame
    assert "HEALTH: WARNING · 1 confirmed issue(s) · evidence 1/2 verified · 5m 56s" in frame
    assert "exit 0" in frame


def test_render_view_stacks_when_narrow():
    assert view.pane_split(80) == (80, 80)
    frame = view.render_view(RESULT, META, {}, 10.0, 80, False)
    lines = frame.splitlines()
    assert all(len(line) <= 80 for line in lines)
    first = next(i for i, line in enumerate(lines) if line.startswith("· [1/5]"))
    ctx = next(i for i, line in enumerate(lines) if line.strip() == "Context")
    assert ctx > first  # stacked vertically, not side by side


def test_color_changes_only_the_escapes():
    plain = view.render_view(RESULT, META, dict(STAGES), 1.0, 120, False)
    colored = view.render_view(RESULT, META, dict(STAGES), 1.0, 120, True)
    assert "\x1b[" in colored
    assert re.sub(r"\x1b\[[0-9;]*m", "", colored) == plain


def test_stage_parser_ignores_noise():
    stages = {}
    assert view.feed_stage(stages, "▶ analysis attempt 1") is False
    assert view.feed_stage(stages, "[9/9] nonsense") is False
    assert view.feed_stage(stages, "[3/5] prefetching 4 blocks") is True
    assert stages == {"3/5": "prefetching 4 blocks"}


def test_live_redraw_and_final_frame(capsys):
    def fake(cmd, emit):
        emit("stderr", "[1/5] source")
        emit("stderr", "streamed answer noise")
        emit("stderr", "[4/5] LLM three-tier analysis")
        emit("stdout", json.dumps(RESULT))
        return 0

    assert run_mod.run(["--file", "x.log"], live=True, width=110, color=False,
                       meta=META, runner=fake) == 0
    out = capsys.readouterr().out
    assert "\x1b[" in out  # the checklist was redrawn in place
    assert "HEALTH: WARNING" in out
    assert "exit 0" in out


def test_exit_code_propagated(capsys):
    rc = run_mod.run([], live=False, width=100, color=False, meta=META,
                     runner=lambda cmd, emit: 3)
    assert rc == 3
    assert "exit 3" in capsys.readouterr().out


def test_json_absent_falls_back_to_a_note(capsys):
    def fake(cmd, emit):
        emit("stderr", "[1/5] source")
        emit("stderr", "error: cannot reach the LLM service")
        return 3

    run_mod.run([], live=False, width=100, color=False, meta=META, runner=fake)
    out = capsys.readouterr().out
    assert "no JSON result from the model layer" in out


def test_library_pane_reads_the_real_result_shapes():
    """knowledge.new_cases/recurrences are ints and known_issues/memory carry
    only status+usage in the real run archive — len() on those crashed once."""
    result = json.loads(json.dumps(RESULT))
    result["knowledge"] = {"mode": "shadow", "host": "h", "matches": [],
                           "new_cases": 1, "recurrences": 0, "diff": None}
    result["known_issues"] = {"status": "ok", "store": "/x.db",
                              "usage": [{"id": 1, "used": "applied", "why": "w"}]}
    result["memory"] = {"status": "no-store", "store": "/y.db"}
    pane = "\n".join(view.render_library_pane(result, 120))
    assert "cases      1 new, 0 recurring" in pane
    assert "known issues ok · 1 reported, 1 applied" in pane
    assert "memory     no-store" in pane
    # and the frame still renders with the int/list mix present
    frame = view.render_view(result, META, {}, 1.0, 120, False)
    assert "Library" in frame


def test_unverified_run_shows_the_banner():
    result = json.loads(json.dumps(RESULT))
    result["verification"] = {"demoted_findings": 1, "reverted_dismissals": 0}
    frame = view.render_view(result, META, {}, 1.0, 120, False)
    assert "HEALTH: UNVERIFIED" in frame


def test_argv_prefparse_forwards_everything_else():
    args, extras = tui_pkg._parse(["--width", "90", "--file", "x.log",
                                   "--no-known-issues"])
    assert extras == ["--file", "x.log", "--no-known-issues"]
    assert args.width == 90 and args.no_live is False and args.color == "auto"


def test_password_prompt_reaches_the_terminal(capfd):
    def fake(cmd, emit):
        emit("stderr", "[dmesg-agent] root privileges are required to "
                       "collect logs (Enter to skip): ")
        emit("stdout", json.dumps(RESULT))
        return 0

    run_mod.run([], live=False, width=100, color=False, meta=META, runner=fake)
    assert "(Enter to skip)" in capfd.readouterr().err


def test_tui_registered_and_disablable(monkeypatch, capsys):
    pf.registry.reset()
    pf.load_plugins()
    assert pf.registry.named("command", "tui") is not None
    pf.registry.reset()
    monkeypatch.setenv("DMESG_AGENT_DISABLE_PLUGINS", "tui")
    from dmesg_agent.cli import _run_cli
    assert _run_cli(["tui", "--file", "nope.log"]) == 2
    assert "unknown command" in capsys.readouterr().err
    pf.registry.reset()


def test_tui_resolves_display_flags_and_meta(monkeypatch, capsys):
    seen = {}

    def fake_run(forwarded, live, width, color, meta=None, runner=None):
        seen.update(forwarded=forwarded, live=live, color=color, meta=meta)
        return 0

    monkeypatch.setattr(run_mod, "run", fake_run)
    assert tui_pkg.tui(["--file", "x.log", "--kernel", "6.12"]) == 0
    assert seen["forwarded"] == ["--file", "x.log", "--kernel", "6.12"]
    assert seen["live"] is False and seen["color"] is False  # capsys stdout is not a tty
    assert seen["meta"]["kernel"] == "6.12" and seen["meta"]["source"] == "x.log"
