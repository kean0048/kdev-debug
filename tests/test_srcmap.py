import subprocess
from pathlib import Path

from dmesg_agent.srcmap import (
    SrcMap,
    extract_symbols,
    kernel_includes_tag,
)
from dmesg_agent.templates import normalize_template

TRACE = [
    "[ 3456.789150] RIP: 0010:ext4_writepages+0x1a2/0x4d0 [ext4]",
    "[ 3456.789200]  <TASK>",
    "[ 3456.789220]  ? do_writepages+0xd5/0x1e0",
    "[ 3456.789240]  ? wb_workfn+0xa5/0x2f0",
]


def _git(tree: Path, *args):
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
           "HOME": str(tree)}
    subprocess.run(["git", "-C", str(tree), *args], check=True, env=env,
                   capture_output=True)


def make_tree(tmp_path: Path) -> Path:
    tree = tmp_path / "kern"
    (tree / "fs" / "ext4").mkdir(parents=True)
    src = """static int ext4_writepages(struct address_space *mapping,
			   struct writeback_control *wbc)
{
	int ret = 0;
	return ret;
}

void wb_workfn(struct work_struct *work)
{
	do_writepages(NULL, NULL);
}

static void ext4_writepages_helper(void)
{
}

static void ext4_report_failure(unsigned long ino)
{
	pr_warn("EXT4-fs error: failed to write inode %lu\\n", ino);
}
"""
    (tree / "fs" / "ext4" / "inode.c").write_text(src)
    (tree / "fs" / "fs-writeback.c").write_text(
        "void wb_workfn2(struct work_struct *work)\n{\n}\n")
    (tree / "Makefile").write_text("VERSION = 7\nPATCHLEVEL = 4\n")
    _git(tree, "init", "-q", ".")
    _git(tree, "add", "-A")
    _git(tree, "commit", "-q", "-m", "one")
    (tree / "fs" / "ext4" / "inode.c").write_text(src.replace("int ret = 0;", "int ret = 1; // fix"))
    _git(tree, "commit", "-q", "-am", "ext4: fix ret init")
    return tree


def test_extract_symbols(tmp_path):
    syms = extract_symbols(TRACE)
    assert ("ext4_writepages", "ext4") in syms
    assert ("do_writepages", "") in syms
    assert ("wb_workfn", "") in syms
    assert len(syms) == len(set(s[0] for s in syms))


def test_lookup_body_history(tmp_path):
    tree = make_tree(tmp_path)
    sm = SrcMap(str(tree), cache_dir=tmp_path / "cache")
    sm.build_index()
    info = sm.lookup("ext4_writepages", module="ext4")
    assert info.file.endswith("fs/ext4/inode.c")
    assert "writeback_control" in info.body and info.body.rstrip().endswith("}")
    assert any("fix ret init" in h for h in info.history)
    # the helper is in the index too
    assert sm.lookup("ext4_writepages_helper") is not None


def test_module_hint_prefers_path(tmp_path):
    tree = make_tree(tmp_path)
    sm = SrcMap(str(tree), cache_dir=tmp_path / "cache")
    sm.build_index()
    info = sm.lookup("wb_workfn2", module="fs")
    assert info.file.endswith("fs/fs-writeback.c")


def test_render(tmp_path):
    tree = make_tree(tmp_path)
    sm = SrcMap(str(tree), cache_dir=tmp_path / "cache")
    text, infos = sm.render([("ext4_writepages", "ext4"), ("wb_workfn", "")])
    assert "fs/ext4/inode.c" in text and "Recent commits" in text
    assert len(infos) == 2


def test_kernel_includes_tag_versions():
    assert kernel_includes_tag("6.12.11+deb13-amd64", "v6.12") is True
    assert kernel_includes_tag("6.11.0", "v6.12") is False
    assert kernel_includes_tag("7.0.0-1025-nvidia", "v7.0-rc1") is True
    assert kernel_includes_tag("6.12.0-rc1", "v6.12") is False
    assert kernel_includes_tag("unknown", "v6.12") is None


def test_lookup_finds_fix_candidates(tmp_path):
    tree = make_tree(tmp_path)
    _git(tree, "tag", "v7.0-rc1")
    sm = SrcMap(str(tree), cache_dir=tmp_path / "cache")
    sm.build_index()
    info = sm.lookup("ext4_writepages", module="ext4")
    assert info.fixes
    assert "fix ret init" in info.fixes[0]["subject"]
    assert info.fixes[0]["first_tag"] == "v7.0-rc1"


def test_render_fix_status_for_running_kernel(tmp_path):
    tree = make_tree(tmp_path)
    _git(tree, "tag", "v7.0-rc1")
    sm = SrcMap(str(tree), cache_dir=tmp_path / "cache")
    text, _ = sm.render([("ext4_writepages", "ext4")], running_kernel="7.4.0")
    assert "Fix candidates" in text and "at or after it upstream" in text
    text2, _ = sm.render([("ext4_writepages", "ext4")], running_kernel="6.11.0")
    assert "NOT in the running kernel" in text2 and "backport" in text2


def test_literal_phrase_drops_masked_edges():
    t = normalize_template(
        "[ 12.5] nvme nvme0: I/O 120 QID 3 timeout, reset controller")
    phrase = SrcMap.literal_phrase(t)
    # the whole literal tail survives; the masked-value neighbours are gone
    assert "timeout, reset controller" in phrase
    assert "#" not in phrase


def test_find_message_locates_print_site(tmp_path):
    tree = make_tree(tmp_path)
    _git(tree, "tag", "v7.0-rc1")
    sm = SrcMap(str(tree), cache_dir=tmp_path / "cache")
    tpl = normalize_template(
        "[ 88.1] EXT4-fs error: failed to write inode 12345")
    hits = sm.find_message([tpl], running_kernel="7.4.0")
    assert hits, "the message print site should be found"
    hit = hits[0]
    assert hit.file.endswith("fs/ext4/inode.c") and hit.line > 0
    assert hit.first_tag == "v7.0-rc1"
    text = sm.render_messages(hits, running_kernel="7.4.0")
    assert "Printed at" in text and "fs/ext4/inode.c" in text


def test_find_message_none_for_absent_text(tmp_path):
    tree = make_tree(tmp_path)
    sm = SrcMap(str(tree), cache_dir=tmp_path / "cache")
    tpl = normalize_template("[1.0] rcu: INFO: rcu_preempt detected stalls")
    assert sm.find_message([tpl]) == []
    assert sm.render_messages([]) == ""


def test_first_release_tag_prefers_final_release(tmp_path):
    from dmesg_agent.srcmap import first_release_tag
    tree = make_tree(tmp_path)
    head = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    _git(tree, "tag", "v7.0-rc1")
    assert first_release_tag(tree, head) == "v7.0-rc1"
    _git(tree, "tag", "v7.0")
    assert first_release_tag(tree, head) == "v7.0"
    assert first_release_tag(tree, "deadbeef1234") == ""
    assert first_release_tag(tree, "not-a-hash") == ""


def test_first_release_tag_matches_tree_ancestor(tmp_path):
    from dmesg_agent.srcmap import first_release_tag
    tree = make_tree(tmp_path)
    first_commit = subprocess.run(
        ["git", "-C", str(tree), "rev-list", "--max-parents=0", "HEAD"],
        capture_output=True, text=True).stdout.split()[0]
    _git(tree, "tag", "v7.0-rc1")   # HEAD only; the older commit is contained too
    assert first_release_tag(tree, first_commit) == "v7.0-rc1"


def test_release_tag_map_batches_commits_to_release(tmp_path):
    from dmesg_agent.srcmap import release_tag_map
    tree = make_tree(tmp_path)
    first = subprocess.run(["git", "-C", str(tree), "rev-list", "--max-parents=0", "HEAD"],
                           capture_output=True, text=True).stdout.split()[0]
    head = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    _git(tree, "tag", "v7.0-rc1")
    _git(tree, "tag", "v7.0")
    got = release_tag_map(tree, {first, head, "deadbeef1234"}, since="2000-01-01")
    assert got.get(first) == "v7.0"
    assert got.get(head) == "v7.0"
    assert "deadbeef1234" not in got
