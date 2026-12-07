"""Jira connector: read-only fetch into a bundle dir, offline (fake transport)."""

import json
import os

import pytest

from dmesg_agent import jira
from dmesg_agent.collectors.bundle import load_bundle
from dmesg_agent.jira import JiraError, fetch_issue

ISSUE = {
    "key": "SUTTON-5241",
    "fields": {
        "summary": "display corruption after resume",
        "status": {"name": "In Progress"},
        "description": "[Summary]\n花屏 at login screen after suspend, ~10%. "
                       "Please collect journalctl-r-hung.log on the device.",
        "comment": {"comments": [
            {"author": {"displayName": "Alice"}, "created": "2026-06-18T09:00:00.000+0000",
             "body": "Reproduces only with Modern Standby enabled."},
            {"author": {"name": "bob"}, "created": "2026-06-19T09:00:00.000+0000",
             "body": "Signature follows the NVIDIA driver, not the kernel."},
        ]},
        "attachment": [
            {"filename": "journal.nvidia_crash.log", "size": 50,
             "content": "https://jira.internal/attachments/j1"},
            {"filename": "../../etc/passwd", "size": 40,
             "content": "https://jira.internal/attachments/j2"},
            {"filename": "big.bin", "size": 10 ** 12,
             "content": "https://jira.internal/attachments/j3"},
        ],
    },
}

NVIDIA_LOG = (
    "[    0.000000] Linux version 6.17.0-1024-oem #17-Ubuntu\n"
    "[   10.0] NVRM: Xid (PCI:0000:02:00): 13, Graphics Exception\n"
    "[   11.0] NVIDIA UNIX x86_64 Kernel Module 595.99.02 Release Build\n"
)


@pytest.fixture
def fake_http(monkeypatch):
    calls = []

    def _get(url, headers, timeout=30):
        calls.append((url, headers))
        if url.endswith("/issue/SUTTON-5241"):
            return 200, json.dumps(ISSUE).encode()
        if url.endswith("/attachments/j1"):
            return 200, NVIDIA_LOG.encode()
        if url.endswith("/attachments/j2"):
            return 200, b"sanitized content\n"
        if url.endswith("/attachments/j3"):
            return 200, b"should never be fetched"
        return 404, b"nope"

    monkeypatch.setattr(jira, "_http_get", _get)
    return calls


def _env(monkeypatch):
    monkeypatch.setenv(jira.JIRA_TOKEN_ENV, "secret-token")
    monkeypatch.setenv(jira.JIRA_URL_ENV, "https://jira.internal")


def test_fetch_writes_issue_context_and_attachments(tmp_path, monkeypatch, fake_http):
    _env(monkeypatch)
    dest = str(tmp_path / "bundle")
    summary = fetch_issue("SUTTON-5241", dest)
    assert summary["key"] == "SUTTON-5241"
    assert (tmp_path / "bundle" / "issue.json").exists()
    assert (tmp_path / "bundle" / "description.txt").read_text().startswith("[Summary]")
    comments = (tmp_path / "bundle" / "comments.txt").read_text()
    assert "Modern Standby" in comments and "NVIDIA driver" in comments
    # attachment fetched under a sanitized basename, oversized one skipped
    assert "journal.nvidia_crash.log" in summary["attachments"]
    assert not (tmp_path / "bundle" / "big.bin").exists()
    assert any("big.bin" in s for s in summary["skipped"])


def test_attachment_path_traversal_is_neutralized(tmp_path, monkeypatch, fake_http):
    _env(monkeypatch)
    dest = str(tmp_path / "b")
    fetch_issue("SUTTON-5241", dest)
    # "../../etc/passwd" must land as a safe basename inside dest, not outside
    assert (tmp_path / "b" / "passwd").exists()
    assert not (tmp_path / "etc").exists()


def test_auth_header_bearer_and_basic(tmp_path, monkeypatch, fake_http):
    _env(monkeypatch)
    fetch_issue("SUTTON-5241", str(tmp_path / "b"))
    _url, headers = fake_http[0]
    assert headers["Authorization"] == "Bearer secret-token"
    monkeypatch.setenv(jira.JIRA_USER_ENV, "alice")
    fake_http.clear()
    fetch_issue("SUTTON-5241", str(tmp_path / "b2"))
    assert fake_http[0][1]["Authorization"].startswith("Basic ")


def test_no_token_errors_without_network(tmp_path, monkeypatch):
    monkeypatch.delenv(jira.JIRA_TOKEN_ENV, raising=False)
    monkeypatch.setenv(jira.JIRA_URL_ENV, "https://jira.internal")
    with pytest.raises(JiraError) as e:
        fetch_issue("X-1", str(tmp_path / "b"))
    assert "token" in str(e.value).lower()


def test_auth_failure_raises(tmp_path, monkeypatch):
    monkeypatch.setenv(jira.JIRA_TOKEN_ENV, "t")
    monkeypatch.setenv(jira.JIRA_URL_ENV, "https://jira.internal")
    monkeypatch.setattr(jira, "_http_get",
                        lambda url, headers, timeout=30: (401, b"denied"))
    with pytest.raises(JiraError):
        fetch_issue("X-1", str(tmp_path / "b"))


def test_no_base_url_errors(tmp_path, monkeypatch):
    monkeypatch.setenv(jira.JIRA_TOKEN_ENV, "t")
    monkeypatch.delenv(jira.JIRA_URL_ENV, raising=False)
    with pytest.raises(JiraError) as e:
        fetch_issue("X-1", str(tmp_path / "b"), base_url=None)
    assert "base URL" in str(e.value)


def test_fetched_dir_loads_as_bundle(tmp_path, monkeypatch, fake_http):
    _env(monkeypatch)
    dest = str(tmp_path / "bundle")
    fetch_issue("SUTTON-5241", dest)
    ib = load_bundle(dest)
    # description/comments become reporter context; the log becomes a corpus member
    assert "花屏" in ib.issue_text or "display corruption" in ib.issue_text
    assert any(m.name == "journal.nvidia_crash.log" for m in ib.members)
    nv = next(m for m in ib.members if m.name == "journal.nvidia_crash.log")
    assert nv.nvidia_driver == "595.99.02"
