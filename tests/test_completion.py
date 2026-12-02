from dmesg_agent.completion import bash_script, complete, zsh_script


def test_complete_top_level_commands():
    assert "learn" in complete(["le"])
    assert "completion" in complete(["comp"])


def test_complete_top_level_options():
    candidates = complete(["--know"])
    assert "--known-issues-db" in candidates
    assert "--knowledge-db" in candidates


def test_complete_learn_options_and_values():
    assert "--extract" in complete(["learn", "--ex"])
    ids = complete(["learn", "--only", "iwl"])
    assert "iwlwifi-firmware" in ids and "iwlwifi-be200" in ids
    providers = complete(["learn", "--provider", "l"])
    assert "local" in providers
    assert complete(["completion", ""]) == ["bash", "zsh", "words"]


def test_completion_scripts_reference_the_dispatcher():
    assert "dmesg-agent completion words" in bash_script()
    assert "complete -o" in bash_script()
    assert "#compdef dmesg-agent" in zsh_script()
    assert "compadd" in zsh_script()


def test_completion_command_prints_script(capsys):
    from dmesg_agent.cli import _run_cli
    assert _run_cli(["completion", "bash"]) == 0
    assert "complete -o" in capsys.readouterr().out


def test_complete_edge_cases():
    assert "learn" in complete([])
    assert "learn" in complete(["dmesg-agent", "le"])
    assert "--provider" in complete(["--prov"])
    assert complete(["learn", "--max-mb", ""]) == []  # path value: shell handles it
    assert complete(["completion", "b"]) == ["bash"]
    assert "--only" in complete(["learn", "--only"])


def test_completion_main_variants(capsys):
    from dmesg_agent.completion import completion_main
    assert completion_main([]) == 0
    assert "usage: dmesg-agent completion" in capsys.readouterr().out
    assert completion_main(["--help"]) == 0
    assert completion_main(["zsh"]) == 0
    assert "#compdef" in capsys.readouterr().out
    assert completion_main(["fish"]) == 2
    assert "unsupported shell" in capsys.readouterr().err
    assert completion_main(["words", "--", "le"]) == 0
    assert "learn" in capsys.readouterr().out


def test_completion_words_failure_is_quiet(monkeypatch):
    from dmesg_agent import completion
    def boom(words):
        raise RuntimeError("boom")
    monkeypatch.setattr(completion, "complete", boom)
    assert completion.completion_main(["words", "x"]) == 1
