"""CLI configuration, host resolution, executor selection and render branches."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from dmesg_agent import cli
from dmesg_agent import plugins as pf
from dmesg_agent.errors import CollectError
from dmesg_agent.llm import LLMError

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "tests" / "data" / "sample_dmesg.txt"


def _isolate(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    for var in list("OPENAI_BASE_URL OPENAI_MODEL OPENAI_API_KEY ANTHROPIC_AUTH_TOKEN "
                    "DMESG_AGENT_BASE_URL DMESG_AGENT_MODEL DMESG_AGENT_API_KEY "
                    "DMESG_AGENT_PROVIDER DEEPSEEK_API_KEY MINIMAX_API_KEY".split()):
        monkeypatch.delenv(var, raising=False)


def test_config_providers_and_show(tmp_path, monkeypatch, capsys):
    _isolate(tmp_path, monkeypatch)
    assert cli._config_main(["providers"]) == 0
    out = capsys.readouterr().out
    assert "PROVIDER" in out and "local" in out
    assert cli._config_main(["show"]) == 0
    assert "no settings saved yet" in capsys.readouterr().out


def test_config_use_set_and_unset(tmp_path, monkeypatch, capsys):
    _isolate(tmp_path, monkeypatch)
    assert cli._config_main(["use", "local", "--base-url", "http://127.0.0.1:9"]) == 0
    assert "provider: local" in capsys.readouterr().out
    assert cli._config_main(["set", "max_tokens", "1234"]) == 0
    assert cli._config_main(["set", "temperature", "0.2"]) == 0
    assert cli._config_main(["set", "api_key", "secret-key"]) == 0
    assert "****" in capsys.readouterr().out
    assert cli._config_main(["show"]) == 0
    out = capsys.readouterr().out
    assert "1234" in out and "temperature: 0.2" in out
    assert cli._config_main(["unset", "api_key"]) == 0
    assert "removed api_key" in capsys.readouterr().out


def test_config_use_rejects_unknown_and_missing_base_url(tmp_path, monkeypatch, capsys):
    _isolate(tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as exc:
        cli._config_main(["use", "nope"])  # argparse choices reject it early
    assert exc.value.code == 2
    assert "invalid choice" in capsys.readouterr().err
    assert cli._config_main(["use", "local"]) == 2
    assert "requires --base-url" in capsys.readouterr().err


def test_config_set_validation_errors(tmp_path, monkeypatch, capsys):
    _isolate(tmp_path, monkeypatch)
    assert cli._config_main(["set", "max_tokens", "not-a-number"]) == 2
    assert "requires a number" in capsys.readouterr().err
    assert cli._config_main(["set", "extra_body", "{not json"]) == 2
    assert "must be a JSON object" in capsys.readouterr().err
    assert cli._config_main(["set", "extra_body", "[1,2]"]) == 2
    assert "must be a JSON object" in capsys.readouterr().err
    assert cli._config_main(["set", "extra_body", '{"seed": 1}']) == 0


def test_config_set_provider_shortcut(tmp_path, monkeypatch, capsys):
    _isolate(tmp_path, monkeypatch)
    assert cli._config_main(["set", "provider", "deepseek"]) == 0
    assert "provider = deepseek" in capsys.readouterr().out
    assert cli._config_main(["set", "provider", "nope"]) == 2
    assert "unknown LLM provider" in capsys.readouterr().err


def _args(**kw):
    base = dict(host_id=None, ssh=None, file=None, bundle=None, user=None,
                ssh_password=False, port=22, key=None, askpass="auto")
    base.update(kw)
    return SimpleNamespace(**base)


def _bundle(**extra):
    return SimpleNamespace(source="local", extra_context=extra)


def test_resolve_host_precedence(tmp_path, capsys):
    assert cli._resolve_host(_args(host_id="jira-1"), _bundle()) == "jira-1"
    assert cli._resolve_host(_args(), _bundle(machine_id="m-1", hostname="h")) == "m-1"
    assert cli._resolve_host(_args(ssh="u@h"), _bundle(hostname="h")) == "h"
    assert cli._resolve_host(_args(ssh="u@h"), _bundle()) == "u@h"
    path = tmp_path / "dmesg.log"
    assert cli._resolve_host(_args(file=str(path)), _bundle()) == "dmesg.log"
    assert "no stable host identity" in capsys.readouterr().err
    assert cli._resolve_host(_args(), _bundle()) == "local"


def test_make_executor_selection():
    from dmesg_agent.passwds import PassResolver
    resolver = PassResolver("none")
    assert cli._make_executor(_args(file="x.log"), resolver) is None
    with pytest.raises(CollectError):
        cli._make_executor(_args(ssh="host-without-user"), resolver)


def test_run_cli_rejects_conflicting_inputs(tmp_path, capsys):
    assert cli._run_cli([str(SAMPLE), "--ssh", "u@h"]) == 2
    assert "cannot be combined with --ssh" in capsys.readouterr().err
    other = tmp_path / "other.log"
    other.write_text("[1.0] clean\n", encoding="utf-8")
    assert cli._run_cli([str(SAMPLE), "--file", str(other)]) == 2
    assert "not both" in capsys.readouterr().err


def _patch_core(monkeypatch, result):
    empty = pf.Registry()
    monkeypatch.setattr(cli.plugin_framework, "load_plugins", lambda: empty)
    monkeypatch.setattr(cli, "run_analysis",
                        lambda *a, **kw: (result, json.dumps(result)))


def _core(*extra):
    return ["--file", str(SAMPLE), "--no-knowledge",
            "--base-url", "http://127.0.0.1:9", *extra]


def test_core_json_output(monkeypatch, capsys):
    result = {"summary": "ok", "findings": [], "inconclusive_concerns": [],
              "dismissed_concerns": []}
    _patch_core(monkeypatch, result)
    assert cli.main(_core("--json")) == 0
    assert json.loads(capsys.readouterr().out)["summary"] == "ok"


def test_core_writes_report_and_skips_missing_html_plugin(monkeypatch, tmp_path, capsys):
    result = {"summary": "ok", "findings": [], "inconclusive_concerns": [],
              "dismissed_concerns": []}
    _patch_core(monkeypatch, result)
    out = tmp_path / "report.md"
    html = tmp_path / "report.html"
    assert cli.main(_core("-o", str(out), "--html", str(html))) == 0
    assert out.is_file() and "dmesg AI diagnosis report" in out.read_text()
    assert "HTML renderer plugin not installed" in capsys.readouterr().err


def test_llm_error_exits_3(monkeypatch, capsys):
    empty = pf.Registry()
    monkeypatch.setattr(cli.plugin_framework, "load_plugins", lambda: empty)

    def boom(*a, **kw):
        raise LLMError("endpoint down")
    monkeypatch.setattr(cli, "run_analysis", boom)
    assert cli.main(_core()) == 3
    assert "endpoint down" in capsys.readouterr().err


def test_unparseable_result_exits_4(monkeypatch):
    empty = pf.Registry()
    monkeypatch.setattr(cli.plugin_framework, "load_plugins", lambda: empty)
    monkeypatch.setattr(cli, "run_analysis", lambda *a, **kw: (None, "not json"))
    assert cli.main(_core()) == 4
