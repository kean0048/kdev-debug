import json
import os

from dmesg_agent import config as cfg_mod


def _isolate(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    for var in ("OPENAI_BASE_URL", "OPENAI_MODEL", "OPENAI_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        monkeypatch.delenv(var, raising=False)


def test_known_issue_defaults_come_from_project(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    config = cfg_mod.load_known_issue_config()
    assert config["top_matches"] == 10
    # a diagnosis must not contact third-party hosts unless asked to
    assert config["lazy_extract"] is False
    assert config["weights"]["base"] == 5.0
    assert config["weights"]["exact_fingerprint"] == 1.0


def test_no_endpoint_is_configured_by_default(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    monkeypatch.delenv("DMESG_AGENT_BASE_URL", raising=False)
    monkeypatch.delenv("DMESG_AGENT_PROVIDER", raising=False)
    cfg = cfg_mod.load_config()
    assert cfg.base_url == ""
    assert cfg.base_url_source == "not set"


def test_known_issue_config_merges_and_preserves(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    path = cfg_mod.config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "provider": "local",
        "known_issues": {
            "top_matches": 7,
            "lazy_extract": False,
            "weights": {"exact_fingerprint": 2.5, "unknown": 9},
        },
    }))
    config = cfg_mod.load_known_issue_config()
    assert config["top_matches"] == 7
    assert config["lazy_extract"] is False
    assert config["weights"]["exact_fingerprint"] == 2.5
    assert config["weights"]["base"] == cfg_mod.DEFAULT_MATCH_WEIGHTS["base"]
    assert "unknown" not in config["weights"]
    # Saving an unrelated setting must not drop the known_issues section.
    cfg_mod.set_file_config("model", "m")
    data = json.loads(path.read_text())
    assert data["known_issues"]["top_matches"] == 7
    assert data["provider"] == "local"


def test_retention_keys_default_and_override(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    config = cfg_mod.load_known_issue_config()
    assert config["max_records"] == 20000
    assert config["prune_protect_days"] == 30
    path = cfg_mod.config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"known_issues": {
        "max_records": 500, "prune_protect_days": 7}}))
    config = cfg_mod.load_known_issue_config()
    assert config["max_records"] == 500
    assert config["prune_protect_days"] == 7
    # negative values are invalid and ignored (the established file-config
    # semantics): the project defaults survive
    path.write_text(json.dumps({"known_issues": {
        "max_records": -5, "prune_protect_days": -1}}))
    config = cfg_mod.load_known_issue_config()
    assert config["max_records"] == 20000
    assert config["prune_protect_days"] == 30


def test_file_config_roundtrip(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    cfg_mod.set_file_config("base_url", "http://10.0.0.9:8080")
    cfg_mod.set_file_config("api_key", "sk-secret")
    assert cfg_mod.load_config().base_url == "http://10.0.0.9:8080"
    assert cfg_mod.load_config().api_key == "sk-secret"
    cfg_mod.unset_file_config("api_key")
    assert cfg_mod.load_config().api_key == ""


def test_precedence_flag_env_file_default(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    cfg_mod.set_file_config("base_url", "http://from-file")
    assert cfg_mod.load_config().base_url == "http://from-file"
    monkeypatch.setenv("OPENAI_BASE_URL", "http://from-env/")
    assert cfg_mod.load_config().base_url == "http://from-env"
    assert cfg_mod.load_config(base_url="http://from-flag").base_url == "http://from-flag"
    cfg_mod.unset_file_config("base_url")
    monkeypatch.delenv("OPENAI_BASE_URL")
    assert cfg_mod.load_config().base_url == cfg_mod.DEFAULT_BASE_URL


def test_numeric_keys(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    cfg_mod.set_file_config("max_tokens", 8192)
    cfg_mod.set_file_config("timeout", 120)
    cfg = cfg_mod.load_config()
    assert cfg.max_tokens == 8192 and cfg.timeout == 120
    # temperature: env wins over the file, for reproducible eval runs
    cfg_mod.set_file_config("temperature", 0.7)
    monkeypatch.setenv("DMESG_AGENT_TEMPERATURE", "0")
    assert cfg_mod.load_config().temperature == 0.0
    monkeypatch.delenv("DMESG_AGENT_TEMPERATURE")
    assert cfg_mod.load_config().temperature == 0.7
    # a bad value (unparseable string) falls back to the default instead of crashing
    path = cfg_mod.config_path()
    data = json.loads(path.read_text())
    data["max_tokens"] = "abc"
    path.write_text(json.dumps(data))
    assert cfg_mod.load_config().max_tokens == 32768


def test_unknown_key_rejected(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    try:
        cfg_mod.set_file_config("rm", "-rf")
        raise AssertionError("should raise ValueError")
    except ValueError:
        pass


def test_missing_or_broken_file_tolerated(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    assert cfg_mod.read_file_config() == {}
    cfg_mod.config_path().parent.mkdir(parents=True, exist_ok=True)
    cfg_mod.config_path().write_text("not json {{")
    assert cfg_mod.read_file_config() == {}


def test_file_mode_0600(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    cfg_mod.set_file_config("api_key", "sk-x")
    assert os.stat(cfg_mod.config_path()).st_mode & 0o777 == 0o600
