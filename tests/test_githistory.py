import subprocess
from pathlib import Path

from dmesg_agent.githistory import distill_commit, ingest_git_history
from dmesg_agent.knownissues import KnownIssueStore


def _git(tree: Path, *args):
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
           "HOME": str(tree)}
    subprocess.run(["git", "-C", str(tree), *args], check=True, env=env,
                   capture_output=True)


def _make_tree(tmp_path: Path) -> Path:
    tree = tmp_path / "kern"
    tree.mkdir()
    (tree / "a.c").write_text("int a;\n")
    _git(tree, "init", "-q", ".")
    _git(tree, "add", "-A")
    _git(tree, "commit", "-q", "-m", "one")
    (tree / "a.c").write_text("int a = 1;\n")
    msg = ("nvme: fix reset timeout deadlock\n\n"
           "The controller deadlocks when a reset races with timeout.\n"
           "Log line: [ 12.34] nvme nvme0: I/O 12 QID 1 timeout, reset controller\n\n"
           "Fixes: 1234567890ab (\"nvme: old work\")\n"
           "Signed-off-by: T <t@t>\n")
    _git(tree, "commit", "-q", "-am", msg)
    _git(tree, "tag", "v7.0-rc1")
    _git(tree, "tag", "v7.0")
    return tree


def test_distill_commit_extracts_cause_fix_snippets():
    body = ("The controller deadlocks.\n"
            "[ 12.34] nvme nvme0: I/O 12 timeout\n\n"
            "Fixes: abcdef1234\nSigned-off-by: t\n")
    rec = distill_commit("deadbeef1234", "nvme: fix timeout", body, "v6.12")
    assert rec["root_cause"].startswith("The controller deadlocks.")
    assert rec["fix"] == {"commit": "deadbeef1234", "upgrade_to": "v6.12"}
    assert rec["log_snippets"] == ["[ 12.34] nvme nvme0: I/O 12 timeout"]
    assert rec["classification"].templates


def test_ingest_git_history_records_fix_and_version(tmp_path):
    tree = _make_tree(tmp_path)
    store = KnownIssueStore(tmp_path / "ki.db")
    report = ingest_git_history(store, tree, since="2000-01-01")
    assert report["new"] == 1 and report["selected"] == 1
    rows = store.list(limit=10)
    assert len(rows) == 1
    row = rows[0]
    assert row["source"] == "git" and row["extracted"] == 1
    assert "deadlock" in row["root_cause"].lower()
    assert row["fix"]["upgrade_to"] == "v7.0"
    fresh = store.get(row["id"])
    assert fresh["extraction_model"] == "git-history"
    assert fresh["templates_json"] != "[]"
    # idempotent rerun
    report2 = ingest_git_history(store, tree, since="2000-01-01")
    assert report2["new"] == 0 and store.count() == 1
    store.close()
