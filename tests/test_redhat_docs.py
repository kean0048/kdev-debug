import urllib.error
from types import SimpleNamespace

import pytest

from dmesg_agent import redhat_docs
from dmesg_agent.knownissues import KnownIssueStore
from dmesg_agent.plugins.learn import learn

URL = ("https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/"
       "whats_new-rhel_10_3_known_issues")

KNOWN_HTML = """<html><body>
<h2 id="known-issues">Known issues</h2>
<p>This section lists known issues in this release.</p>
<h2 id="kernel-nvme">Kernel: NVMe controller reset under I/O load</h2>
<p>The NVMe controller resets under sustained I/O load. Workaround: disable APST.</p>
<h2 id="net-i40e">Networking: i40e transmit timeout under load</h2>
<p>The i40e driver reports a transmit queue timeout under heavy network load.</p>
</body></html>"""

FIXED_HTML = """<html><body>
<h2 id="kernel-nvme-fixed">Kernel: NVMe reset fixed in kernel 6.12.0-55</h2>
<p>The NVMe controller reset issue is fixed in the kernel update.</p>
</body></html>"""


def test_parse_rhel_html_extracts_versioned_issues():
    issues = redhat_docs.parse_rhel_html(KNOWN_HTML, "10.3", "known", URL)
    assert len(issues) == 2
    assert "NVMe controller reset" in issues[0]["title"]
    assert all(issue["version_tag"] == "RHEL 10.3" for issue in issues)
    assert all(issue["status"] == "known" for issue in issues)
    assert issues[0]["source_id"].startswith("rhel-10.3-known-")
    assert issues[0]["distilled"] is True
    assert issues[0]["root_cause"]
    fixed = redhat_docs.parse_rhel_html(FIXED_HTML, "10.3", "fixed", URL)
    assert fixed[0]["status"] == "fixed"
    assert fixed[0]["fix"]["url"].startswith("https://")


def test_parse_rhel_html_supports_definition_lists():
    html = """<dl>
    <dt>Kernel: nvme reset under load</dt>
    <dd>The controller resets and the workaround is to disable APST.</dd>
    </dl>"""
    issues = redhat_docs.parse_rhel_html(html, "10.3", "known", URL)
    assert len(issues) == 1
    assert "nvme reset" in issues[0]["title"]
    assert "disable APST" in issues[0]["root_cause"]


def test_load_rhel_docs_from_saved_html(tmp_path):
    (tmp_path / "10.3-known.html").write_text(KNOWN_HTML)
    issues = redhat_docs.load_rhel_docs("10.3", "known", html_dir=str(tmp_path))
    assert len(issues) == 2
    with pytest.raises(redhat_docs.RedHatDocsError, match="no saved page"):
        redhat_docs.load_rhel_docs("10.3", "fixed", html_dir=str(tmp_path))


def test_fetch_403_tells_the_user_how_to_import(monkeypatch):
    def forbidden(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)

    monkeypatch.setattr(redhat_docs.urllib.request, "urlopen", forbidden)
    with pytest.raises(redhat_docs.RedHatDocsError, match="403"):
        redhat_docs.load_rhel_docs("10.3", "known")


def test_learn_ingests_saved_redhat_pages(tmp_path):
    root = tmp_path / "docs"
    root.mkdir()
    (root / "10.3-known.html").write_text(KNOWN_HTML)
    (root / "10.3-fixed.html").write_text(FIXED_HTML)
    db = tmp_path / "ki.db"
    code = learn(["--redhat", "10.3", "--redhat-html", str(root),
                  "--db", str(db)])
    assert code == 0
    rows = KnownIssueStore(db).list(limit=10)
    assert len(rows) == 3
    assert all(row["source"] == "redhat-docs" for row in rows)
    assert all(row["version_tag"] == "RHEL 10.3" for row in rows)
    assert any(row["status"] == "fixed" for row in rows)
    assert all(row["extracted"] for row in rows)


def test_detect_rhel_version_prefers_issue_text():
    from dmesg_agent.plugins.context_known_issues import _detect_rhel_version
    ctx = SimpleNamespace(
        issue_text="Customer runs RHEL 10.3 and reports nvme resets",
        bundle=SimpleNamespace(distro="Red Hat Enterprise Linux 10.2"))
    assert _detect_rhel_version(ctx) == "RHEL 10.3"
    ctx = SimpleNamespace(issue_text="",
                          bundle=SimpleNamespace(
                              distro="Red Hat Enterprise Linux 9.5 (Plow)"))
    assert _detect_rhel_version(ctx) == "RHEL 9.5"
    ctx = SimpleNamespace(issue_text="kernel 6.12.0-55, Debian 13",
                          bundle=SimpleNamespace(distro="Debian 13"))
    assert _detect_rhel_version(ctx) is None
