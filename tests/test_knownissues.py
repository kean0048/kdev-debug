import gzip
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from dmesg_agent.knownissues import (
    Classification,
    KnownIssueStore,
    classify_text,
    is_noise_issue,
    series_key,
)
from dmesg_agent.lore import _lore_request, fetch_lore_search, iter_mbox
from dmesg_agent.plugins.learn import build_parser, learn


def test_classify_oom():
    c = classify_text(
        "Out of memory killer fires under load",
        "Kernel log: [ 123.456] Out of memory: Killed process 1234 (chrome)")
    assert c.subsystem == "memory"
    assert c.fault_class == "oom"
    assert c.has_log


def test_classify_nvme():
    c = classify_text(
        "nvme0 I/O timeout resetting controller",
        "[ 456.789] nvme nvme0: I/O 12 QID 1 timeout, reset controller")
    assert c.subsystem == "storage"
    assert c.fault_class == "nvme"


def test_classify_unclassified_without_signal():
    c = classify_text("random discussion with no kernel signal", "")
    assert c.subsystem == "unclassified"
    assert c.fault_class == "unclassified"
    assert c.fingerprint  # still has a fingerprint for the fallback bucket


def test_classify_tokens_are_bounded():
    c = classify_text("ata6 SATA link failure", "ata6: SError { CommWake } "
                      "ata6: hardreset failed " * 20)
    assert len(c.tokens) <= 40


def _mk(cls, title="t", source="lore", source_id="m@x", url="https://lore/1",
       root="", fix=None, conf=0.0):
    return dict(source=source, source_id=source_id, url=url, title=title,
                classification=cls, root_cause=root, fix=fix, confidence=conf)


def test_store_insert_and_idempotent(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("oom kill", "[1.0] Out of memory: Killed process 1 (x)")
    assert store.upsert(**_mk(c, source_id="m1")) is True
    assert store.count() == 1
    # same (source, source_id) is idempotent
    assert store.upsert(**_mk(c, source_id="m1")) is False
    assert store.count() == 1


def test_store_dedupes_same_fingerprint_across_sources(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    c1 = classify_text("nvme timeout", "[1.0] nvme nvme0: I/O 12 timeout, reset")
    c2 = classify_text("nvme timeout (bugzilla)", "[2.0] nvme nvme0: I/O 12 timeout, reset")
    assert c1.fingerprint == c2.fingerprint
    assert store.upsert(**_mk(c1, source="lore", source_id="l1",
                              url="https://lore/1")) is True
    # different source, same fingerprint -> merges URL, no new row
    assert store.upsert(**_mk(c2, source="bugzilla", source_id="b1",
                              url="https://bz/1")) is False
    assert store.count() == 1
    row = store.get(1)
    assert row["urls"] == ["https://lore/1", "https://bz/1"]


def test_store_three_level_index(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    store.upsert(**_mk(classify_text("oom", "[1.0] Out of memory: Killed process 1 (x)"),
                       source_id="m1"))
    store.upsert(**_mk(classify_text("nvme", "[2.0] nvme nvme0: I/O timeout"),
                       source_id="m2"))
    assert store.list(subsystem="memory")[0]["fault_class"] == "oom"
    assert store.list(subsystem="storage", fault_class="nvme")[0]["source_id"] == "m2"
    stats = store.stats()
    assert stats["total"] == 2
    assert {s["subsystem"] for s in stats["subsystems"]} == {"memory", "storage"}


def test_record_is_tiny(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("nvme timeout", "[1.0] nvme nvme0: I/O 12 timeout, reset")
    store.upsert(**_mk(c, source_id="m1",
                       root="firmware bug fixed in FW 1.3",
                       fix={"upgrade_to": "FW 1.3"}))
    # the distilled record must stay far below 1 KB on disk
    size = (tmp_path / "ki.db").stat().st_size
    assert size < 8192, f"store grew to {size} bytes for one record"


def test_fix_pointers_and_snippets_are_bounded(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("nvme timeout", "[1.0] nvme nvme0: I/O 12 timeout")
    store.upsert(**_mk(c, fix={"url": "https://example/" + "x" * 400,
                               "bug": "1234567890"}))
    row = store.get(1)
    assert len(row["fix"]["url"]) == 300
    assert row["fix"]["bug"] == "1234567890"
    store.set_extraction(1, symptom="s", root_cause="r", fix={},
                         log_snippets=["x" * 500] * 6, confidence=0.5)
    row = store.get(1)
    assert len(row["log_snippets"]) == 4
    assert all(len(snippet) == 200 for snippet in row["log_snippets"])


def test_dedup_backfills_source_date_status_and_fix_pointer(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("nvme timeout", "[1.0] nvme nvme0: I/O 12 timeout")
    assert store.upsert(**_mk(c, source_id="m1")) is True
    row = store.get(1)
    assert row["source_date"] == "" and row["status"] == "unknown"
    # A cross-source duplicate of the same fingerprint enriches the old row.
    assert store.upsert(source="bugzilla:test", source_id="b1", url="https://b/1",
                        title="dup", classification=c, fix={"bug": "42"},
                        status="fixed",
                        source_date="2026-11-20T00:00:00+00:00") is False
    row = store.get(1)
    assert row["status"] == "fixed"
    assert row["source_date"].startswith("2026-11-20")
    assert row["fix"]["bug"] == "42"


def test_watermark_cursor(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    assert store.get_watermark("lore") == ""
    store.set_watermark("lore", "2026-11-28T00:00:00Z")
    assert store.get_watermark("lore") == "2026-11-28T00:00:00Z"


# ------------------------------------------------------------------- mbox

_MBOX = """From a@example.com Mon Nov 25 10:00:00 2026
Message-ID: <msg1@example.com>
Date: Mon, 25 Nov 2026 10:00:00 +0000
Subject: [PATCH] nvme: fix timeout on controller reset

[ 456.789] nvme nvme0: I/O 12 QID 1 timeout, reset controller

From b@example.com Mon Nov 26 10:00:00 2026
Message-ID: <msg2@example.com>
Date: Tue, 26 Nov 2026 10:00:00 +0000
Subject: OOM killer kills chrome

[ 123.456] Out of memory: Killed process 1234 (chrome)

"""


def test_iter_mbox(tmp_path):
    path = tmp_path / "lore.mbox"
    path.write_text(_MBOX)
    issues = iter_mbox(str(path))
    assert len(issues) == 2
    assert issues[0]["source_id"] == "msg1@example.com"
    assert issues[0]["url"] == "https://lore.kernel.org/all/msg1@example.com/"
    assert "nvme" in issues[0]["body"]
    assert issues[1]["date"].startswith("2026-11-26")


def test_learn_parser_defaults():
    p = build_parser()
    args = p.parse_args(["--mbox", "x.mbox"])
    assert args.source == "lore" and args.interval == 3600 and not args.loop
    assert not args.prune and not args.prune_dry


def test_learn_registered():
    from dmesg_agent import plugins as pf
    pf.registry.reset()
    pf.load_plugins()
    assert pf.registry.named("command", "learn") is not None
    assert pf.registry.named("command", "distill") is not None


def test_distill_is_learn_with_extract(monkeypatch):
    from dmesg_agent.plugins import learn as learn_mod
    calls = []
    monkeypatch.setattr(learn_mod, "learn",
                        lambda argv: calls.append(argv) or 0)
    assert learn_mod.distill(["--max-extract", "1"]) == 0
    assert calls == [["--extract", "--max-extract", "1"]]
    assert learn_mod.distill(["--extract", "--max-extract", "2"]) == 0
    assert calls[-1] == ["--extract", "--max-extract", "2"]


def _seed_reextract_store(db):
    """Two high-value (patch / Fixes:) rows + one low-value chatter row, all
    unextracted. Distinct bodies keep the structural fingerprints apart so
    upsert does not merge them into one row. The store is closed so the command
    reopens it."""
    store = KnownIssueStore(db)
    rows = [("p1@x", "[PATCH] nvme: fix timeout on reset",
             "[1.0] nvme nvme0: I/O 12 QID 1 timeout, reset controller"),
            ("p2@x", "ext4: journal error Fixes: abc123def",
             "[2.0] EXT4-fs error (device sda1): ext4_journal_check_start:88"),
            ("c1@x", "Attempt to replace NAS with a Raspberry Pi 5",
             "some off-list discussion about hardware prices and enclosures")]
    for sid, title, body in rows:
        c = classify_text(title, body)
        store.upsert(**_mk(c, title=title, source_id=sid))
    store.close()


def _mock_reextract(monkeypatch, fetched):
    from dmesg_agent.plugins import learn as learn_mod
    monkeypatch.setattr(
        learn_mod, "fetch_source",
        lambda row, cache=None: (fetched.append(row["source_id"])
                                 or (row["title"], "body with a fix")))
    monkeypatch.setattr(
        learn_mod, "extract_issue",
        lambda client, title, body: {"symptom": "s", "root_cause": "rc",
                                     "fix": {}, "log_snippets": [],
                                     "confidence": 0.9})


def test_reextract_backfills_high_value_only(tmp_path, monkeypatch):
    db = tmp_path / "ki.db"
    _seed_reextract_store(db)
    fetched: list = []
    _mock_reextract(monkeypatch, fetched)
    code = learn(["--reextract", "--db", str(db), "--max-extract", "0",
                  "--reextract-delay", "0", "--base-url", "http://127.0.0.1:1"])
    assert code == 0
    assert sorted(fetched) == ["p1@x", "p2@x"]  # low-value c1@x skipped
    store = KnownIssueStore(db)
    rows = {r["source_id"]: r for r in store.list(limit=100)}
    assert rows["p1@x"]["extracted"] == 1 and rows["p1@x"]["root_cause"] == "rc"
    assert rows["p2@x"]["extracted"] == 1
    assert rows["c1@x"]["extracted"] == 0
    store.close()


def test_reextract_all_includes_low_value(tmp_path, monkeypatch):
    db = tmp_path / "ki.db"
    _seed_reextract_store(db)
    fetched: list = []
    _mock_reextract(monkeypatch, fetched)
    code = learn(["--reextract", "--reextract-all", "--db", str(db),
                  "--max-extract", "0", "--reextract-delay", "0",
                  "--base-url", "http://127.0.0.1:1"])
    assert code == 0
    assert sorted(fetched) == ["c1@x", "p1@x", "p2@x"]


def test_reextract_is_resumable(tmp_path, monkeypatch):
    db = tmp_path / "ki.db"
    _seed_reextract_store(db)
    fetched: list = []
    _mock_reextract(monkeypatch, fetched)
    argv = ["--reextract", "--db", str(db), "--max-extract", "0",
            "--reextract-delay", "0", "--base-url", "http://127.0.0.1:1"]
    assert learn(argv) == 0
    assert sorted(fetched) == ["p1@x", "p2@x"]
    fetched.clear()
    assert learn(argv) == 0  # both high-value rows now extracted=1
    assert fetched == []     # nothing left to re-fetch


def test_reextract_respects_max_extract(tmp_path, monkeypatch):
    db = tmp_path / "ki.db"
    _seed_reextract_store(db)
    fetched: list = []
    _mock_reextract(monkeypatch, fetched)
    code = learn(["--reextract", "--db", str(db), "--max-extract", "1",
                  "--reextract-delay", "0", "--base-url", "http://127.0.0.1:1"])
    assert code == 0
    assert len(fetched) == 1
    store = KnownIssueStore(db)
    done = [r["source_id"] for r in store.list(limit=100) if r["extracted"] == 1]
    assert done == ["p2@x"]  # the Fixes: row (tier 0) wins the capped slot
    store.close()


def test_classify_ata_is_storage_not_network():
    # "SATA link failure" must not be misread as a network link
    c = classify_text("ata6 SATA link failure disables device",
                      "ata6: SError: { CommWake }\nata6: hardreset failed")
    assert c.subsystem == "storage"
    assert c.fault_class == "ata"
    assert "network" not in c.subsystems


def test_iter_mbox_supports_gzip(tmp_path):
    path = tmp_path / "lore.mbox.gz"
    with gzip.open(path, "wt") as f:
        f.write(_MBOX)
    issues = iter_mbox(str(path))
    assert len(issues) == 2


def test_iter_mbox_rejects_html(tmp_path):
    path = tmp_path / "search.html"
    path.write_text("<!doctype html><html><title>search</title></html>")
    with pytest.raises(ValueError, match="HTML"):
        iter_mbox(str(path))


def test_iter_mbox_rejects_non_mbox(tmp_path):
    path = tmp_path / "empty.mbox"
    path.write_text("just some prose, no mail envelope")
    with pytest.raises(ValueError, match="no messages"):
        iter_mbox(str(path))


def test_learn_reports_bad_input_and_exits_2(tmp_path, capsys):
    path = tmp_path / "search.html"
    path.write_text("<html><body>not an mbox</body></html>")
    code = learn(["--mbox", str(path), "--db", str(tmp_path / "ki.db")])
    captured = capsys.readouterr()
    assert code == 2
    assert "HTML" in captured.err


def test_primary_class_follows_first_signal():
    # A patch thread can quote an unrelated "Failed to start" line later; the
    # primary L1/L2 must follow the first signal (nvme), not alphabetical order.
    c = classify_text("nvme-tcp: validate the TLS handshake timeout",
                      "nvme: timeout\nFailed to start foo.service")
    assert c.subsystem == "storage"
    assert c.fault_class == "nvme"
    assert "service" in c.subsystems  # still multi-label


def test_lore_search_request_shape():
    url, data, headers = _lore_request("nvme timeout", full_threads=False)
    assert "q=nvme+timeout" in url and url.endswith("&x=m")
    assert data == b"z=results+only"
    assert "dmesg-agent" in headers["User-Agent"] and "renhai2.k@gmail.com" in headers["User-Agent"]
    _url, data2, _h = _lore_request("x", full_threads=True)
    assert data2 == b"x=full+threads"


class _FakeResp:
    def __init__(self, body: bytes):
        self.body, self.pos = body, 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def read(self, n=-1):
        chunk = self.body[self.pos:self.pos + n]
        self.pos += len(chunk)
        return chunk


def test_fetch_lore_search_mocked(monkeypatch, tmp_path):
    from dmesg_agent import lore as lore_mod
    body = gzip.compress(_MBOX.encode())
    monkeypatch.setattr(lore_mod.urllib.request, "urlopen",
                        lambda req, timeout=None: _FakeResp(body))
    calls = []
    path, truncated = fetch_lore_search("nvme timeout", max_mb=1,
                                        progress=calls.append)
    assert not truncated
    try:
        issues = iter_mbox(path)
        assert len(issues) == 2
        # progress reports decompressed mbox bytes (lore streams gzip)
        assert calls and calls[-1] == len(_MBOX.encode())
    finally:
        __import__("pathlib").Path(path).unlink(missing_ok=True)


def test_fetch_lore_search_size_cap(monkeypatch):
    from dmesg_agent import lore as lore_mod
    body = b"x" * (2 * 1024 * 1024)
    monkeypatch.setattr(lore_mod.urllib.request, "urlopen",
                        lambda req, timeout=None: _FakeResp(body))
    with pytest.raises(ValueError, match="exceeds"):
        fetch_lore_search("broad query", max_mb=1)


def test_fetch_lore_search_keep_partial(monkeypatch):
    # keep_partial: stop at the cap but keep the newest-first prefix —
    # no probe byte is thrown away.
    from dmesg_agent import lore as lore_mod
    body = _MBOX.encode() * 20_000  # far above the 1 MB cap
    monkeypatch.setattr(lore_mod.urllib.request, "urlopen",
                        lambda req, timeout=None: _FakeResp(body))
    path, truncated = fetch_lore_search("broad", max_mb=1, keep_partial=True)
    try:
        assert truncated
        assert 0 < Path(path).stat().st_size <= 1024 * 1024
        assert iter_mbox(path)  # prefix still yields whole messages
    finally:
        Path(path).unlink(missing_ok=True)


def test_fetch_lore_search_keep_partial_gzip(monkeypatch):
    # lore streams GZIPPED mboxes: inflating while downloading is what makes
    # a byte-truncated prefix parseable at all (a raw gzip cut mid-stream
    # raised EOFError in iter_mbox before this fix).
    from dmesg_agent import lore as lore_mod
    body = gzip.compress(_MBOX.encode() * 20_000)
    monkeypatch.setattr(lore_mod.urllib.request, "urlopen",
                        lambda req, timeout=None: _FakeResp(body))
    path, truncated = fetch_lore_search("broad", max_mb=1, keep_partial=True)
    try:
        assert truncated
        assert 0 < Path(path).stat().st_size <= 1024 * 1024
        issues = iter_mbox(path)  # must not raise EOFError
        assert len(issues) >= 2
    finally:
        Path(path).unlink(missing_ok=True)


def test_learn_lore_search_end_to_end(monkeypatch, tmp_path, capsys):
    from dmesg_agent.plugins import learn as learn_mod
    src = tmp_path / "search.mbox"
    src.write_text(_MBOX)
    monkeypatch.setattr(learn_mod, "fetch_lore_search",
                        lambda query, full_threads=False, max_mb=128,
                               progress=None, keep_partial=False: (str(src), False))
    db = tmp_path / "ki.db"
    code = learn(["--lore-search", "nvme timeout", "--db", str(db), "--limit", "10"])
    assert code == 0
    from dmesg_agent.knownissues import KnownIssueStore
    store = KnownIssueStore(db)
    assert store.count() == 2


def test_noise_filter_releases_and_review_series():
    assert is_noise_issue("Linux 6.12.120-rc2 review", "",
                          classify_text("Linux 6.12.120-rc2 review"))
    assert is_noise_issue("[PATCH 6.12 000/816] 6.12.120-rc1 review", "",
                          classify_text("[PATCH 6.12 000/816] 6.12.120-rc1 review"))
    assert is_noise_issue("random discussion with no signal", "",
                          classify_text("random discussion with no signal"))


def test_noise_filter_keeps_specific_issues():
    title = "[PATCH 6.12 378/816] nvmet-tcp: validate the TLS handshake timeout"
    assert not is_noise_issue(title, "", classify_text(title))
    oom_line = "[1.0] Out of memory: Killed process 1 (x)"
    assert not is_noise_issue("OOM", oom_line, classify_text("OOM", oom_line))


def test_noise_filter_bulk_mail_kinds():
    for title in (
        "[GIT PULL] nvme updates for Linux 7.4",
        "[ANNOUNCE] Release v6.12.114-cip34",
        "[meta-yocto][scarthgap 3/3] yocto-bsps: update to v6.6.160",
        "[OE-core][scarthgap 42/55] linux-yocto/6.6: update to v6.6.157",
        'FAILED: patch "[PATCH] nvmet-tcp: validate the TLS handshake timeout"',
        "Re: Linux 7.1-rc2",
        "[PULL] drm-misc-next",
        "Fwd: intel-gfx-bugs Digest, Vol 91, Issue 2",
    ):
        assert is_noise_issue(title, "", classify_text(title)), title
    title = "[PATCH] nvmet-tcp: fix use-after-free when TLS handshake completes"
    assert not is_noise_issue(title, "", classify_text(title))


def test_series_key_collapses_versions_and_replies():
    a = series_key("[PATCH v3 1/2] nvmet-tcp: validate the TLS handshake timeout")
    b = series_key("Re: [PATCH v2 2/2] nvmet-tcp: validate the TLS handshake timeout")
    assert a == b == "nvmet-tcp: validate the tls handshake timeout"


def test_store_dedupes_patch_series(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    c1 = classify_text("[PATCH v2 1/2] nvmet-tcp: validate TLS handshake timeout", "")
    c2 = classify_text("[PATCH v3 2/2] nvmet-tcp: validate TLS handshake timeout", "")
    key = series_key("[PATCH v2 1/2] nvmet-tcp: validate TLS handshake timeout")
    assert store.upsert(source="lore", source_id="a", url="https://lore/a",
                        title="v2 patch", classification=c1, series_key=key) is True
    assert store.upsert(source="lore", source_id="b", url="https://lore/b",
                        title="v3 patch", classification=c2, series_key=key) is False
    assert store.count() == 1
    assert store.get(1)["urls"] == ["https://lore/a", "https://lore/b"]


def test_primary_prefers_title_subsystem_over_generic_signal():
    c = classify_text("[PATCH 75/98] nvmet-tcp: hold the queue while the TLS timer is armed",
                      "Failed to start foo.service")
    assert c.subsystem == "storage"
    assert c.fault_class == "unclassified"  # no storage signature in the text


def test_primary_ignores_noise_class_when_title_is_specific():
    c = classify_text("[PATCH 5/7] nvmet-tcp: add wq_unbound module parameter",
                      "No space left on device")
    assert c.subsystem == "storage"


def test_fetch_lore_search_rejects_html_early(monkeypatch, tmp_path):
    from dmesg_agent import lore as lore_mod
    body = b"<!doctype html><html><body>search page</body></html>" + b"x" * 100
    monkeypatch.setattr(lore_mod.urllib.request, "urlopen",
                        lambda req, timeout=None: _FakeResp(body))
    with pytest.raises(ValueError, match="HTML"):
        fetch_lore_search("x", max_mb=1)


def test_learn_extracts_pending_records(tmp_path, monkeypatch):
    from dmesg_agent.plugins import learn as learn_mod
    src = tmp_path / "m.mbox"
    src.write_text(_MBOX)
    calls = []

    def fake_extract(client, title, body):
        calls.append(title)
        return {"symptom": "s", "root_cause": "rc",
                "fix": {"commit": "abc123"}, "log_snippets": [],
                "confidence": 0.9}

    monkeypatch.setattr(learn_mod, "extract_issue", fake_extract)
    db = tmp_path / "ki.db"
    code = learn(["--mbox", str(src), "--db", str(db), "--extract",
                  "--max-extract", "1"])
    assert code == 0
    assert len(calls) == 1
    store = KnownIssueStore(db)
    extracted = [r for r in store.list() if r["extracted"]]
    assert len(extracted) == 1
    assert extracted[0]["root_cause"] == "rc"
    assert extracted[0]["fix"]["commit"] == "abc123"
    assert extracted[0]["confidence"] == 0.9


def test_ci_noise_filtered():
    for title in (
        "\u2714 CI.Hooks: success for drm/xe: Fix build",
        "=?utf-8?q?=E2=9C=93_CI=2EHooks=3A_success_for_drm/xe?=",
        "\u2717 CI.Hooks: failure for XE HDCP Enablement",
    ):
        assert is_noise_issue(title, "", classify_text(title)), title


def test_iter_mbox_decodes_rfc2047_subject(tmp_path):
    path = tmp_path / "ci.mbox"
    path.write_text(
        "From a@example.com Mon Nov 25 10:00:00 2026\n"
        "Message-ID: <ci@example.com>\n"
        "Date: Mon, 25 Nov 2026 10:00:00 +0000\n"
        "Subject: =?utf-8?q?=E2=9C=93_CI=2EHooks=3A_success_for_drm/xe?=\n"
        "\n"
        "CI body\n\n")
    issues = iter_mbox(str(path))
    assert "CI.Hooks" in issues[0]["title"]


def test_search_ranks_exact_fingerprint_before_same_class(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    line0 = "[1.0] nvme nvme0: I/O 12 timeout, reset controller"
    line1 = "[2.0] nvme nvme1: I/O 99 timeout, reset controller"
    c0 = classify_text("nvme timeout", line0)
    c1 = classify_text("nvme timeout", line1)
    assert c0.fault_class == c1.fault_class == "nvme"
    assert c0.fingerprint != c1.fingerprint
    store.upsert(source="lore", source_id="m0", url="u0", title="a",
                 classification=c0)
    store.upsert(source="lore", source_id="m1", url="u1", title="b",
                 classification=c1)
    hits = store.search(fingerprint=c0.fingerprint, fault_classes=c0.fault_classes,
                        subsystems=c0.subsystems, tokens=c0.tokens)
    assert [h["id"] for h in hits[:2]] == [1, 2]
    assert "exact fingerprint" in hits[0]["match"]
    assert "same fault class" in hits[1]["match"]


def test_search_rejects_class_only_matches(tmp_path):
    """Recall gate: a bare fault-class overlap must not admit a row.

    Measured on live runs, class-only matches (a btrfs patch injected into an
    EXT4 failure) are rejected by the model every time while diluting the
    prompt, so they are dropped before scoring. Strong signals (template /
    fingerprint / token overlap) still rank normally.
    """
    store = KnownIssueStore(tmp_path / "ki.db")
    class_only = Classification(
        subsystems=["firmware"], fault_classes=["firmware"],
        subsystem="firmware", fault_class="firmware", fingerprint="fp-a",
        core={}, tokens=["alpha", "beta"], has_log=True)
    similar = Classification(
        subsystems=["firmware"], fault_classes=["unclassified"],
        subsystem="firmware", fault_class="unclassified", fingerprint="fp-b",
        core={}, tokens=["iwlwifi", "firmware", "ucode", "missing"],
        has_log=True)
    store.upsert(source="lore", source_id="a", url="u1", title="class only",
                 classification=class_only)
    store.upsert(source="lore", source_id="b", url="u2", title="similar",
                 classification=similar)
    hits = store.search(fault_classes=["firmware"], subsystems=["firmware"],
                        tokens=["iwlwifi", "firmware", "ucode", "missing"],
                        limit=5)
    assert [hit["id"] for hit in hits] == [2]
    assert hits[0]["similarity"] == 1.0


def test_search_gate_fingerprint_needs_token_support(tmp_path):
    """Exact fingerprint alone must not admit a row (A/B 2026-12-18).

    Without device/codes core, the fingerprint degrades to the bare
    signature, so every OOM/EDAC-style record collides with every other.
    Token corroboration (sim >= 0.15) is required to trust it.
    """
    store = KnownIssueStore(tmp_path / "ki.db")
    xfstests = Classification(
        subsystems=["memory"], fault_classes=["oom"],
        subsystem="memory", fault_class="oom", fingerprint="fp-oom",
        core={}, tokens=["tmpfs", "xfstests", "generic"], has_log=True)
    store.upsert(source="lore", source_id="x", url="u", title="xfstests oom",
                 classification=xfstests)
    # same fingerprint, zero token corroboration: not injected
    assert store.search(fingerprint="fp-oom", tokens=["killed", "process",
                                                      "chrome"]) == []
    # token corroboration present: injected (sim = 1/6 = 0.167 >= 0.15)
    hits = store.search(fingerprint="fp-oom",
                        tokens=["killed", "process", "chrome", "tmpfs"])
    assert [h["id"] for h in hits] == [1]


def test_search_gate_template_needs_majority_overlap(tmp_path):
    """Template overlap admits only at tsim >= 0.5 (shared/min)."""
    store = KnownIssueStore(tmp_path / "ki.db")
    row = Classification(
        subsystems=["storage"], fault_classes=["lockdep"],
        subsystem="storage", fault_class="lockdep", fingerprint="fp-t",
        core={}, tokens=["alpha", "beta", "gamma"], has_log=True,
        templates=["T1", "T2", "T3"])
    store.upsert(source="lore", source_id="t", url="u", title="tpl row",
                 classification=row)
    # structural signals need token corroboration (sim 0.167 >= 0.15):
    # shared 1 of min(3, 3) = 0.33 template overlap is too weak -> rejected
    assert store.search(tokens=["alpha", "q2", "q3", "q4"],
                        templates=["T1", "Q4", "Q5"]) == []
    # shared 1 of min(2, 3) = 0.5 with token corroboration -> admitted
    hits = store.search(tokens=["alpha", "q2", "q3", "q4"], templates=["T1", "Q4"])
    assert [h["id"] for h in hits] == [1]
    # majority template overlap alone, zero token corroboration -> rejected
    # (the A/B lockdep case: masked "possible deadlock in <fn>" boilerplate)
    assert store.search(tokens=["q1", "q2", "q3", "q4"],
                        templates=["T1", "Q4"]) == []


def test_search_weights_are_configurable(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    class_lead = Classification(  # passes the gate via token overlap only
        subsystems=["misc"], fault_classes=["firmware"],
        subsystem="misc", fault_class="firmware", fingerprint="fp-a",
        core={}, tokens=["firmware", "alpha", "beta"], has_log=True)
    similar = Classification(
        subsystems=["firmware"], fault_classes=["unclassified"],
        subsystem="firmware", fault_class="unclassified", fingerprint="fp-b",
        core={}, tokens=["iwlwifi", "firmware", "ucode", "missing"],
        has_log=True)
    store.upsert(source="lore", source_id="a", url="u1", title="class lead",
                 classification=class_lead)
    store.upsert(source="lore", source_id="b", url="u2", title="similar",
                 classification=similar)
    hits = store.search(fault_classes=["firmware"], subsystems=["firmware"],
                        tokens=["iwlwifi", "firmware", "ucode", "missing"],
                        limit=5)
    assert [hit["id"] for hit in hits] == [2, 1]
    hits = store.search(fault_classes=["firmware"], subsystems=["firmware"],
                        tokens=["iwlwifi", "firmware", "ucode", "missing"],
                        weights={"same_fault_class": 5.0}, limit=5)
    assert [hit["id"] for hit in hits] == [1, 2]


def test_search_version_filter_never_mixes_versions(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("nvme timeout", "[1.0] nvme nvme0: I/O 12 timeout")
    for version in ("RHEL 10.2", "RHEL 10.3"):
        store.upsert(source="redhat-docs", source_id=f"doc-{version}",
                     url="https://docs.redhat.com/x", title=f"nvme timeout {version}",
                     classification=c, version_tag=version, status="known")
    hits = store.search(fingerprint=c.fingerprint, fault_classes=c.fault_classes,
                        subsystems=c.subsystems, tokens=c.tokens,
                        version_filter="RHEL 10.3")
    assert [hit["version_tag"] for hit in hits] == ["RHEL 10.3"]
    # No detected product version: version-tagged docs must not be injected.
    assert store.search(fingerprint=c.fingerprint, fault_classes=c.fault_classes,
                        subsystems=c.subsystems, tokens=c.tokens) == []


def test_search_ignores_generic_fault_classes(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("i8042 keylock",
                      "[2.668332] i8042: Warning: Keylock active")
    assert c.fault_class == "warning"
    store.upsert(source="lore", source_id="m1", url="u", title="keylock",
                 classification=c)
    # "warning" is a generic triage bucket, not a similarity signal
    assert store.search(fault_classes=["warning"]) == []


def test_search_ignores_unrelated_issues(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    oom = classify_text("oom", "[1.0] Out of memory: Killed process 1 (x)")
    store.upsert(source="lore", source_id="m1", url="u", title="oom",
                 classification=oom)
    q = classify_text("nvme timeout", "[2.0] nvme nvme0: I/O 12 timeout")
    assert store.search(fingerprint=q.fingerprint, fault_classes=q.fault_classes,
                        subsystems=q.subsystems, tokens=q.tokens) == []


def test_noise_filter_pull_tag_anywhere():
    # lore prefixes list tags: [Intel-gfx] [PULL] drm-misc-next must still be
    # rejected, as must a Re: [GIT PULL] mail.
    for title in ("[Intel-gfx] [PULL] drm-misc-next",
                  "Re: [GIT PULL] nvme fixes for Linux 7.4"):
        assert is_noise_issue(title, "", classify_text(title)), title


def test_max_extract_caps_attempts_even_when_empty(tmp_path, monkeypatch):
    from dmesg_agent.plugins import learn as learn_mod
    src = tmp_path / "m.mbox"
    src.write_text(_MBOX)
    calls = []

    def empty_extract(client, title, body):
        calls.append(title)
        return None

    monkeypatch.setattr(learn_mod, "extract_issue", empty_extract)
    code = learn(["--mbox", str(src), "--db", str(tmp_path / "ki.db"),
                  "--extract", "--max-extract", "1"])
    assert code == 0
    assert len(calls) == 1


# ------------------------------------------------------- regression: review fixes

def test_ingest_cross_source_same_id_does_not_collide(tmp_path):
    # bugzilla id 123 and launchpad id 123 are different issues (learn.py
    # once keyed `seen` on source_id alone and silently dropped the second).
    from dmesg_agent.plugins.learn import _ingest, build_parser
    store = KnownIssueStore(tmp_path / "ki.db")
    args = build_parser().parse_args(["--db", str(tmp_path / "ki.db")])
    issues = [
        {"source": "bugzilla:h1", "source_id": "123", "url": "u1",
         "title": "nvme timeout", "date": "",
         "body": "[1.0] nvme nvme0: I/O 12 timeout, reset controller"},
        {"source": "launchpad", "source_id": "123", "url": "u2",
         "title": "oom kill", "date": "",
         "body": "[2.0] Out of memory: Killed process 1 (x)"},
    ]
    res = _ingest(store, issues, args, set())
    assert res["new"] == 2
    assert store.count() == 2


def test_fingerprint_merge_requires_struct_signal(tmp_path):
    # A words-only classification (no signature) must NOT merge unrelated
    # rows that happen to share a fingerprint.
    store = KnownIssueStore(tmp_path / "ki.db")
    words = Classification(
        subsystems=["storage"], fault_classes=["unclassified"],
        subsystem="storage", fault_class="unclassified",
        fingerprint="shared-fp", core={"kind": "words", "words": ["nvme"]},
        tokens=["nvme"], has_log=False)
    assert store.upsert(source="lore", source_id="a", url="u1",
                        title="issue one", classification=words) is True
    assert store.upsert(source="lore", source_id="b", url="u2",
                        title="issue two", classification=words) is True
    assert store.count() == 2
    # ...while a real struct fingerprint still merges across sources.
    c = classify_text("nvme timeout", "[1.0] nvme nvme0: I/O 12 timeout")
    assert store.upsert(source="lore", source_id="s1", url="u3",
                        title="report", classification=c) is True
    assert store.upsert(source="bugzilla:x", source_id="s2", url="u4",
                        title="dup", classification=c) is False
    assert store.count() == 3


def test_search_single_scan_multi_block_tags(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    oom = classify_text("oom", "[1.0] Out of memory: Killed process 1 (x)")
    nvme = classify_text("nvme", "[2.0] nvme nvme0: I/O 12 timeout")
    store.upsert(source="lore", source_id="o", url="u1", title="oom",
                 classification=oom)
    store.upsert(source="lore", source_id="n", url="u2", title="nvme",
                 classification=nvme)
    hits = store.search_multi([
        ("L1-2", dict(fingerprint=oom.fingerprint,
                      fault_classes=oom.fault_classes,
                      subsystems=oom.subsystems, tokens=oom.tokens)),
        ("L9-9", dict(fingerprint=nvme.fingerprint,
                      fault_classes=nvme.fault_classes,
                      subsystems=nvme.subsystems, tokens=nvme.tokens)),
    ], limit=5)
    by_id = {h["id"]: h for h in hits}
    assert {h["block"] for h in hits} == {"L1-2", "L9-9"}
    assert by_id[1]["block"] == "L1-2" and by_id[2]["block"] == "L9-9"
    # plain search() still returns results (wrapper path); the recall gate
    # requires a real signal (tokens), a bare class/subsystem query returns []
    assert store.search(fault_classes=["oom"], subsystems=["memory"],
                        tokens=oom.tokens)
    assert store.search(fault_classes=["oom"], subsystems=["memory"]) == []


def test_batch_and_exists(tmp_path):
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    c = classify_text("oom", "[1.0] Out of memory: Killed process 1 (x)")
    with store.batch():
        store.upsert(source="lore", source_id="m1", url="u", title="t",
                     classification=c)
    assert store.exists("lore", "m1")
    assert not store.exists("lore", "nope")
    # committed at batch exit: a fresh connection sees the rows
    with KnownIssueStore(db) as other:
        assert other.count() == 1


def test_extraction_survives_flaky_llm_calls(tmp_path, monkeypatch):
    # One failed extraction must not disable the whole distillation pass;
    # only _EXTRACT_DISABLE_AFTER consecutive failures do.
    from dmesg_agent.plugins import learn as learn_mod
    src = tmp_path / "m.mbox"
    src.write_text(_MBOX)
    state = {"extracted": 0, "attempts": 0, "disabled": False, "consec": 0}
    args = build_parser().parse_args(["--mbox", str(src), "--extract"])

    def boom(client, title, body):
        raise RuntimeError("endpoint down")

    monkeypatch.setattr(learn_mod, "extract_issue", boom)
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("oom", "[1.0] Out of memory: Killed process 1 (x)")
    store.upsert(source="lore", source_id="m1", url="u", title="t",
                 classification=c)
    row = store.get_by_source_id("lore", "m1")
    learn_mod._extract_row(store, row, "t", "b", None, args, state)
    assert state["attempts"] == 1 and not state["disabled"]
    learn_mod._extract_row(store, row, "t", "b", None, args, state)
    assert not state["disabled"]
    learn_mod._extract_row(store, row, "t", "b", None, args, state)
    assert state["disabled"]


def test_stored_text_strips_control_characters(tmp_path):
    # KB text is re-injected into prompts/reports: control bytes from
    # untrusted mail must not survive into the store (tab stays).
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("nvme timeout", "")
    assert store.upsert(source="lore", source_id="m1", url="https://lore/1",
                        title="nvme\x00 ti\x1b[31mme", classification=c,
                        root_cause="ra\x07ce", fix={"workaround": "w\x01ork"})
    row = store.get_by_source_id("lore", "m1")
    assert "\x00" not in row["title"] and "\x1b" not in row["title"]
    assert "\x07" not in row["root_cause"]
    assert "\x01" not in row["fix"]["workaround"]
    store.set_extraction(row["id"], symptom="s\x00ym", root_cause="r\x08c",
                         fix={"commit": "abc\x09def"}, log_snippets=[],
                         confidence=0.5)
    fresh = store.get(row["id"])
    assert "\x00" not in fresh["symptom"] and "\x08" not in fresh["root_cause"]
    assert "\t" in fresh["fix"]["commit"]  # tabs are not control noise
    store.close()


# ------------------------------------------------------------- retention

def _recent_iso(days_ago=1):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")


def _seed_row(store, source_id, *, ingested_at="2020-01-01T00:00:00Z",
              extracted=0, fix="{}", status="unknown", version_tag="",
              use_count=0, match_count=0):
    """Direct row insert.

    Prune fixtures need full control of the value signals, and `upsert`'s
    fingerprint dedup would merge identical classifications into one row.
    """
    store._conn.execute(
        "INSERT INTO known_issues(source, source_id, ingested_at, extracted, "
        "fix_json, status, version_tag, use_count, match_count) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        ("test", source_id, ingested_at, extracted, fix, status,
         version_tag, use_count, match_count))
    store._commit()
    return source_id


def _source_ids(store):
    return {row["source_id"] for row in store.list(limit=1000)}


def test_prune_under_cap_is_noop(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    for i in range(5):
        _seed_row(store, f"m{i}")
    report = store.prune(10)
    assert report["evicted"] == 0
    assert report["total_after"] == 5
    assert store.count() == 5
    store.close()


def test_prune_order_values_least_valuable_first(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    _seed_row(store, "matched", match_count=5)
    _seed_row(store, "fixed-pointer", fix='{"commit": "abc123"}')
    _seed_row(store, "extracted", extracted=1)
    _seed_row(store, "plain")
    report = store.prune(3)  # 4 records, cap 3 → evict the plain one
    assert report["evicted"] == 1
    assert _source_ids(store) == {"matched", "fixed-pointer", "extracted"}
    store.close()


def test_prune_protected_tiers_never_evicted(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    _seed_row(store, "versioned", version_tag="RHEL 10.3")
    _seed_row(store, "fixed", status="fixed")
    _seed_row(store, "applied", use_count=2)
    _seed_row(store, "young", ingested_at=_recent_iso(1))
    for i in range(20):
        _seed_row(store, f"plain{i}")
    report = store.prune(10, protect_days=30)  # 24 records, cap 10
    assert report["evicted"] == 14
    remaining = _source_ids(store)
    assert {"versioned", "fixed", "applied", "young"} <= remaining
    assert store.count() == 10
    store.close()


def test_prune_when_everything_is_protected(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    _seed_row(store, "a", version_tag="RHEL 10.3")
    _seed_row(store, "b", status="fixed")
    report = store.prune(1)  # 2 records, cap 1, but no evictable candidate
    assert report["evicted"] == 0
    assert "protected" in report.get("note", "")
    assert store.count() == 2
    store.close()


def test_prune_dry_run_changes_nothing(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    for i in range(10):
        _seed_row(store, f"m{i}")
    report = store.prune(5, protect_days=0, dry_run=True)
    assert report["evicted"] == 5
    assert report["dry_run"] is True
    assert store.count() == 10
    report = store.prune(5, protect_days=0)
    assert store.count() == 5
    store.close()


def test_prune_cap_zero_is_disabled(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    for i in range(3):
        _seed_row(store, f"m{i}")
    report = store.prune(0)
    assert report["evicted"] == 0
    assert report["total_after"] == 3
    assert store.count() == 3
    store.close()


def test_record_matches_feedback(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    _seed_row(store, "m1")
    row_id = store.get_by_source_id("test", "m1")["id"]
    store.record_matches([row_id, 9999, None, "x"])  # garbage skipped
    row = store.get(row_id)
    assert row["match_count"] == 1
    assert row["last_matched_at"]
    store.record_matches([row_id])
    assert store.get(row_id)["match_count"] == 2
    store.record_matches([])  # no-op, no error
    assert store.get(row_id)["match_count"] == 2
    store.close()


def test_record_usage_counts_applied_only(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    for sid in ("a", "b", "c"):
        _seed_row(store, sid)
    ids = {sid: store.get_by_source_id("test", sid)["id"]
           for sid in ("a", "b", "c")}
    touched = store.record_usage([
        {"id": ids["a"], "used": "applied", "why": "the reset race"},
        {"id": ids["b"], "used": "considered", "why": "seen, not needed"},
        {"id": ids["c"], "used": "rejected", "why": "wrong target"},
        {"id": 9999, "used": "applied", "why": "ghost record"},
        {"used": "applied"},
        "garbage",
    ])
    assert touched == 1
    assert store.get(ids["a"])["use_count"] == 1
    assert store.get(ids["a"])["last_used_at"]
    assert store.get(ids["b"])["use_count"] == 0
    assert store.get(ids["c"])["use_count"] == 0
    store.record_usage([{"id": ids["a"], "used": "applied"}])
    assert store.get(ids["a"])["use_count"] == 2
    store.close()


def test_learn_prune_short_circuit(tmp_path, monkeypatch, capsys):
    from dmesg_agent.plugins import learn as learn_mod
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    for i in range(12):
        _seed_row(store, f"m{i}")
    store.close()
    monkeypatch.setattr(learn_mod, "load_known_issue_config",
                        lambda: {"max_records": 5, "prune_protect_days": 0})
    assert learn(["--db", str(db), "--prune-dry"]) == 0
    assert "would evict 7" in capsys.readouterr().err
    assert KnownIssueStore(db).count() == 12
    assert learn(["--db", str(db), "--prune"]) == 0
    err = capsys.readouterr().err
    assert "evicted 7" in err and "never evicted" in err
    assert KnownIssueStore(db).count() == 5


def test_learn_prune_reports_disabled_cap(tmp_path, monkeypatch, capsys):
    from dmesg_agent.plugins import learn as learn_mod
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    for i in range(3):
        _seed_row(store, f"m{i}")
    store.close()
    monkeypatch.setattr(learn_mod, "load_known_issue_config",
                        lambda: {"max_records": 0, "prune_protect_days": 30})
    assert learn(["--db", str(db), "--prune"]) == 0
    assert "cap disabled" in capsys.readouterr().err
    assert KnownIssueStore(db).count() == 3


def test_learn_prune_without_store_does_not_create_it(tmp_path, capsys):
    missing = tmp_path / "missing.db"
    assert learn(["--db", str(missing), "--prune"]) == 0
    assert "no known-issue store" in capsys.readouterr().err
    assert not missing.exists()


def test_learn_auto_prunes_after_ingest(tmp_path, monkeypatch, capsys):
    from dmesg_agent.plugins import learn as learn_mod
    src = tmp_path / "m.mbox"
    src.write_text(_MBOX)  # ingests 2 fresh records
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    for i in range(5):
        _seed_row(store, f"old{i}")  # 5 stale records, 2020 ingest
    store.close()
    monkeypatch.setattr(learn_mod, "load_known_issue_config",
                        lambda: {"max_records": 1, "prune_protect_days": 0})
    code = learn(["--mbox", str(src), "--db", str(db)])
    assert code == 0
    err = capsys.readouterr().err
    assert "prune:" in err
    remaining = _source_ids(KnownIssueStore(db))
    # the stale rows are always the least valuable and oldest → always gone;
    # the fresh ones may survive a same-second grace edge, so bound, not pin
    assert not (remaining & {f"old{i}" for i in range(5)})
    assert len(remaining) <= 2


def test_backfill_versions_resolves_commit_to_release(tmp_path):
    import subprocess as sp
    tree = tmp_path / "kern"
    tree.mkdir()
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
           "HOME": str(tree)}
    (tree / "a.c").write_text("int a;\n")
    sp.run(["git", "-C", str(tree), "init", "-q", "."], check=True, env=env)
    sp.run(["git", "-C", str(tree), "add", "-A"], check=True, env=env)
    sp.run(["git", "-C", str(tree), "commit", "-q", "-m", "one"], check=True, env=env)
    sha = sp.run(["git", "-C", str(tree), "rev-parse", "HEAD"],
                 capture_output=True, text=True).stdout.strip()
    sp.run(["git", "-C", str(tree), "tag", "v6.12-rc1"], check=True, env=env)
    sp.run(["git", "-C", str(tree), "tag", "v6.12"], check=True, env=env)
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("x", "[1.0] nvme nvme0: I/O 12 timeout")
    store.upsert(source="lore", source_id="a", url="u", title="t",
                 classification=c, fix={"commit": sha})
    store.upsert(source="lore", source_id="b", url="u", title="t2",
                 classification=classify_text("x", "[2.0] Out of memory: Killed process 1"),
                 fix={"commit": "deadbeef1234"})
    report = store.backfill_versions(tree)
    assert report["scanned"] == 2 and report["resolved"] == 1
    assert report["updated"] == 1 and report["unresolved"] == 1
    rows = {r["source_id"]: r for r in store.list(limit=10)}
    assert rows["a"]["fix"]["upgrade_to"] == "v6.12"
    assert "upgrade_to" not in rows["b"]["fix"]
    assert store.backfill_versions(tree)["updated"] == 0  # idempotent
    store.close()


def test_mark_extraction_empty_keeps_row_out_of_backfill(tmp_path):
    store = KnownIssueStore(tmp_path / "ki.db")
    c = classify_text("x", "[1.0] nvme nvme0: I/O 12 timeout")
    store.upsert(source="lore", source_id="m1", url="u", title="[PATCH] add feature",
                 classification=c)
    row = store.get_by_source_id("lore", "m1")
    store.mark_extraction_empty(row["id"], "test-model")
    fresh = store.get(row["id"])
    assert fresh["extracted"] == 2
    assert fresh["extraction_model"] == "test-model"
    # re-marking must not overwrite a real extraction
    store.mark_extraction_empty(row["id"], "other")
    assert store.get(row["id"])["extraction_model"] == "test-model"
    store.close()


def test_high_value_selection_includes_defect_threads_not_feature_patches():
    from dmesg_agent.plugins.learn import _is_high_value_row, _reextract_rank
    assert _is_high_value_row({"source": "lore", "title": "[BUG] ext4: oops in foo"})
    assert _is_high_value_row({"source": "lore", "title": "[PATCH] nvme: fix timeout"})
    assert not _is_high_value_row({"source": "lore", "title": "[PATCH] add new feature"})
    assert not _is_high_value_row({"source": "lore", "title": "off-list chatter"})
    assert _is_high_value_row(
        {"source": "bugzilla:bugzilla.kernel.org", "title": "USB-C crash"})
    assert _reextract_rank({"source": "bugzilla:bugzilla.kernel.org", "title": "x"}) \
        < _reextract_rank({"source": "lore", "title": "nvme: fix timeout"})
