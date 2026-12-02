"""Password acquisition must never prompt accidentally in non-interactive runs."""

import subprocess
import sys

import pytest

from dmesg_agent import passwds
from dmesg_agent.passwds import PassResolver


def test_invalid_mode_rejected():
    with pytest.raises(ValueError):
        PassResolver("telepathy")


def test_none_mode_never_prompts(monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("must not prompt")
    monkeypatch.setattr(PassResolver, "_terminal", boom)
    monkeypatch.setattr(PassResolver, "_gui", boom)
    resolver = PassResolver("none")
    assert resolver.get() is None
    assert resolver.has_password is False


def test_cached_password_returned_without_prompt(monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("must not prompt")
    monkeypatch.setattr(PassResolver, "_terminal", boom)
    resolver = PassResolver("auto")
    resolver._cached = "s3cret"
    assert resolver.has_password is True
    assert resolver.get() == "s3cret"


def test_terminal_mode_uses_hidden_input(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(passwds.getpass, "getpass", lambda prompt: "pw")
    resolver = PassResolver("terminal")
    assert resolver.get() == "pw"
    assert resolver.get() == "pw"  # cached, no second prompt


def test_terminal_eof_is_a_skip(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    def eof(prompt):
        raise EOFError
    monkeypatch.setattr(passwds.getpass, "getpass", eof)
    assert PassResolver("terminal").get() is None
    assert capsys.readouterr().err == "\n"


def test_terminal_requires_a_tty(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert PassResolver("terminal").get() is None


def test_auto_falls_back_to_gui(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(PassResolver, "_gui", lambda self, prompt: "from-gui")
    resolver = PassResolver("auto")
    assert resolver.get() == "from-gui"
    assert resolver.has_password is True


def test_gui_needs_a_display(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert PassResolver("gui").get() is None


def _gui_env(monkeypatch, which):
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(passwds.shutil, "which", which)


def test_gui_uses_zenity(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout="pw\n")

    _gui_env(monkeypatch, lambda name: "/usr/bin/" + name if name == "zenity" else None)
    monkeypatch.setattr(passwds.subprocess, "run", run)
    assert PassResolver("gui").get() == "pw"
    assert seen["cmd"][0] == "zenity"


def test_gui_falls_back_to_kdialog(monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, stdout="pw\n")

    _gui_env(monkeypatch, lambda name: "/usr/bin/" + name if name == "kdialog" else None)
    monkeypatch.setattr(passwds.subprocess, "run", run)
    assert PassResolver("gui").get() == "pw"
    assert seen["cmd"][0] == "kdialog"


def test_gui_without_a_dialog_tool(monkeypatch):
    _gui_env(monkeypatch, lambda name: None)
    assert PassResolver("gui").get() is None


def test_gui_timeout_and_oserror_are_skips(monkeypatch):
    _gui_env(monkeypatch, lambda name: "/usr/bin/zenity")

    def timeout(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)
    monkeypatch.setattr(passwds.subprocess, "run", timeout)
    assert PassResolver("gui").get() is None

    def oserror(cmd, **kw):
        raise OSError("no display")
    monkeypatch.setattr(passwds.subprocess, "run", oserror)
    assert PassResolver("gui").get() is None


def test_gui_cancel_and_empty_password(monkeypatch):
    _gui_env(monkeypatch, lambda name: "/usr/bin/zenity")
    monkeypatch.setattr(
        passwds.subprocess, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="pw\n"))
    assert PassResolver("gui").get() is None
    monkeypatch.setattr(
        passwds.subprocess, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="\n"))
    assert PassResolver("gui").get() is None
