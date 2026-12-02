from datetime import datetime
from types import SimpleNamespace

from dmesg_agent.ingest_catalog import CATALOG, selected_entries
from dmesg_agent.knownissues import KnownIssueStore
from dmesg_agent.plugins.learn import _auto_years, build_parser

_MBOX = """From a@example.com Mon Nov 25 10:00:00 2026
Message-ID: <auto1@example.com>
Date: Mon, 25 Nov 2026 10:00:00 +0000
Subject: [PATCH] nvme: fix timeout on controller reset

[ 456.789] nvme nvme0: I/O 12 QID 1 timeout, reset controller

"""


def test_catalog_covers_main_subsystems():
    ids = [entry["id"] for entry in CATALOG]
    assert len(ids) == len(set(ids))
    subsystems = {entry["subsystem"] for entry in CATALOG}
    assert {"storage", "memory", "gpu", "network", "hardware",
            "locking"} <= subsystems
    for entry in CATALOG:
        assert entry["id"] and entry["subsystem"]
        assert entry.get("lore") or entry.get("bugzilla")
        assert 1 <= entry.get("max_mb", 32) <= 256
        assert entry.get("tracker_limit", 8) >= 1
    assert any(entry.get("launchpad") for entry in CATALOG)
    assert any(entry.get("fedora") for entry in CATALOG)


def test_fix_bearing_mail_extracts_first():
    from dmesg_agent.plugins.learn import _extract_score
    fix = {"title": "nvme: fix timeout", "body": "Fixes: abc1234",
           "source": "lore"}
    patch = {"title": "[PATCH] nvme: cleanup", "body": "", "source": "lore"}
    fixed_bug = {"title": "nvme timeout", "source": "bugzilla:test",
                 "body": "Status: RESOLVED FIXED\nreporter text"}
    open_bug = {"title": "nvme timeout", "source": "bugzilla:test",
                "body": "Status: NEW\nreporter text"}
    chat = {"title": "Re: discussion", "body": "", "source": "lore"}
    scores = [_extract_score(m) for m in
              (fix, fixed_bug, patch, open_bug, chat)]
    assert scores == sorted(scores, reverse=True), scores


def test_relevance_terms_drop_connectors():
    from dmesg_agent.plugins.learn import _relevance_terms
    terms = _relevance_terms('nvme "reset controller"')
    assert {"nvme", "reset", "controller"} <= terms
    assert "the" not in terms


def test_auto_worklist_resumes_after_budget(monkeypatch, tmp_path):
    from dmesg_agent.plugins import learn as learn_mod
    calls = []

    def fake_lore(query, full_threads=False, max_mb=128, progress=None,
                  keep_partial=False):
        calls.append(("lore", query))
        src = tmp_path / "big.mbox"
        src.write_text(
            "From a@example.com Mon Nov 25 10:00:00 2026\n"
            "Message-ID: <big@example.com>\n"
            "Date: Mon, 25 Nov 2026 10:00:00 +0000\n"
            "Subject: [PATCH] nvme: fix timeout on controller reset\n\n"
            + "x" * 1_200_000 + "\n")
        return str(src), False

    def fake_bugzilla(base, query, limit=8, progress=None):
        calls.append(("bugzilla", query))
        return [{"source": "bugzilla:test", "source_id": "9",
                 "url": "https://b/9", "title": "nvme: reset controller timeout",
                 "body": "[2.0] nvme nvme1: I/O 99 QID 2 timeout, reset controller",
                 "date": ""}]

    monkeypatch.setattr(learn_mod, "fetch_lore_search", fake_lore)
    monkeypatch.setattr(learn_mod, "fetch_bugzilla", fake_bugzilla)
    db = tmp_path / "ki.db"
    argv = ["--max-queries", "1", "--since-year", str(datetime.now().year),
            "--max-mb", "1", "--db", str(db)]
    assert learn_mod.learn(argv) == 0
    assert [call[0] for call in calls] == ["lore"]
    calls.clear()
    # The budget stopped the first run mid-worklist; the next run resumes at
    # the tracker item instead of re-downloading the same lore year.
    assert learn_mod.learn(argv) == 0
    assert [call[0] for call in calls] == ["bugzilla"]
    # Both items are now complete: an immediate rerun does no network at all.
    calls.clear()
    assert learn_mod.learn(argv) == 0
    assert calls == []
    # --refresh forces a re-check.
    assert learn_mod.learn(argv + ["--refresh"]) == 0
    assert calls and calls[0][0] == "lore"
    store = KnownIssueStore(db)
    assert store.count() == 2


def test_auto_splits_oversized_year_by_month(monkeypatch, tmp_path):
    from dmesg_agent.plugins import learn as learn_mod
    calls = []
    src = tmp_path / "small.mbox"

    def fake_lore(query, full_threads=False, max_mb=128, progress=None,
                  keep_partial=False):
        calls.append(query)
        src.write_text(_MBOX)
        if query.endswith(f"d:{datetime.now().year}0101..{datetime.now().year}1231"):
            return str(src), True  # truncated probe: newest-first, carries Nov
        return str(src), False

    monkeypatch.setattr(learn_mod, "fetch_lore_search", fake_lore)
    monkeypatch.setattr(learn_mod, "fetch_bugzilla",
                        lambda base, query, limit=8, progress=None: [])
    year = datetime.now().year
    db = tmp_path / "ki.db"
    code = learn_mod.learn(["--max-queries", "1", "--since-year", str(year),
                            "--max-mb", "64", "--db", str(db)])
    assert code == 0
    # the probe's messages are kept and ingested, not thrown away
    assert KnownIssueStore(db).count() == 1
    # older months are filled in…
    assert any(f"d:{year}0101..{year}0131" in query for query in calls)
    # …including the month the probe was cut in (re-fetched whole)…
    assert any(f"d:{year}1101.." in query for query in calls)
    # …but months the probe already carried are never re-downloaded.
    assert not any(f"d:{year}1201.." in query for query in calls)


def test_extract_score_prefers_pointers_and_evidence():
    from dmesg_agent.plugins.learn import _extract_score

    class Cls:
        has_log = True
        core = {"dev": ["nvme0"], "codes": ["errno=2"]}

    date = "2026-11-01T00:00:00+00:00"
    fix = {"title": "nvme: fix timeout", "body": "Fixes: abc1234",
           "source": "lore", "date": date}
    patch = {"title": "[PATCH] nvme: cleanup", "body": "",
             "source": "lore", "date": date}
    tracker = {"title": "nvme timeout", "body": "Status: NEW",
               "source": "bugzilla:test", "date": date}
    assert _extract_score(fix, Cls()) > _extract_score(patch, Cls())
    assert _extract_score(patch, Cls()) > _extract_score(tracker, Cls())
    assert _extract_score(patch, Cls()) > _extract_score(patch, None)


def test_extraction_heap_keeps_top_k():
    from dmesg_agent.plugins.learn import _offer_extraction
    heap = []
    for i in range(5):
        _offer_extraction(heap, 3, (float(i), 0.0, i, {"id": i}))
    assert sorted(entry[0] for entry in heap) == [2.0, 3.0, 4.0]
    _offer_extraction(heap, 3, (10.0, 0.0, 10, {"id": 10}))
    assert len(heap) == 3
    assert any(entry[0] == 10.0 for entry in heap)
    assert min(entry[0] for entry in heap) == 3.0


def test_extraction_quota_is_global_not_first_batch(monkeypatch, tmp_path):
    from dmesg_agent.plugins import learn as learn_mod
    first = tmp_path / "first.mbox"
    second = tmp_path / "second.mbox"
    first.write_text(
        "From a@example.com Mon Nov 25 10:00:00 2026\n"
        "Message-ID: <first@example.com>\n"
        "Date: Mon, 25 Nov 2026 10:00:00 +0000\n"
        "Subject: [PATCH] nvme: cleanup reset path\n\n"
        "[ 1.0] nvme nvme0: I/O 12 QID 1 timeout, reset controller\n\n")
    second.write_text(
        "From b@example.com Mon Nov 25 10:00:00 2026\n"
        "Message-ID: <second@example.com>\n"
        "Date: Mon, 25 Nov 2026 10:00:00 +0000\n"
        "Subject: nvme: fix timeout regression\n\n"
        "Fixes: abc1234\n"
        "[ 2.0] nvme nvme1: I/O 99 QID 2 timeout, reset controller\n\n")
    calls = []

    def fake_extract(client, title, body):
        calls.append(title)
        return {"symptom": "s", "root_cause": "r", "fix": {},
                "log_snippets": [], "confidence": 0.5}

    monkeypatch.setattr(learn_mod, "extract_issue", fake_extract)
    db = tmp_path / "ki.db"
    code = learn_mod.learn(["--mbox", str(first), "--mbox", str(second),
                            "--extract", "--max-extract", "1",
                            "--db", str(db)])
    assert code == 0
    # The second batch's Fixes-bearing mail outranks the first batch's patch,
    # even though the first batch was ingested first.
    assert calls == ["nvme: fix timeout regression"]
    store = KnownIssueStore(db)
    extracted = [row for row in store.list(limit=10) if row["extracted"]]
    assert len(extracted) == 1
    assert extracted[0]["title"] == "nvme: fix timeout regression"


def test_parser_accepts_refresh_flags():
    args = build_parser().parse_args(["--refresh", "--refresh-days", "7"])
    assert args.refresh is True
    assert args.refresh_days == 7


def test_parser_accepts_auto_flags():
    args = build_parser().parse_args(["--auto", "--auto-max-mb", "64",
                                      "--auto-max-queries", "2",
                                      "--auto-only", "aer"])
    assert args.auto is True
    assert args.auto_max_mb == 64
    assert args.auto_max_queries == 2
    assert args.auto_only == ["aer"]


def test_selected_entries_limit_and_only():
    assert selected_entries(0) == CATALOG
    assert selected_entries(2) == CATALOG[:2]
    only = selected_entries(0, {"aer"})
    assert [entry["id"] for entry in only] == ["aer"]


def test_auto_years_newest_first():
    years = list(_auto_years(SimpleNamespace(auto_since_year=2024)))
    assert years[-1] == 2024
    assert years[0] == datetime.now().year
    assert all(newer > older for newer, older in zip(years, years[1:], strict=False))


def test_auto_years_default_is_last_two():
    # Without --since-year only the current and the previous year are crawled.
    assert build_parser().parse_args([]).auto_since_year is None
    years = list(_auto_years(SimpleNamespace(auto_since_year=None)))
    end = datetime.now().year
    assert years == [end, end - 1]


def test_learn_auto_runs_lore_and_bugzilla(monkeypatch, tmp_path):
    from dmesg_agent.plugins import learn as learn_mod
    src = tmp_path / "auto.mbox"
    src.write_text(_MBOX)
    calls = []

    def fake_lore(query, full_threads=False, max_mb=128, progress=None,
                  keep_partial=False):
        calls.append(("lore", query))
        src.write_text(_MBOX)  # auto removes each downloaded mbox
        return str(src), False

    def fake_bugzilla(base, query, limit=8, progress=None):
        calls.append(("bugzilla", query))
        return [{"source": "bugzilla:test", "source_id": "9",
                 "url": "https://b/9", "title": "nvme: reset controller timeout",
                 "body": "[2.0] nvme nvme1: I/O 99 QID 2 timeout, reset controller",
                 "date": ""}]

    monkeypatch.setattr(learn_mod, "fetch_lore_search", fake_lore)
    monkeypatch.setattr(learn_mod, "fetch_bugzilla", fake_bugzilla)
    db = tmp_path / "ki.db"
    # No explicit source and no --auto: the catalog is the default action.
    code = learn_mod.learn([
        "--max-queries", "1", "--since-year", str(datetime.now().year),
        "--db", str(db)])
    assert code == 0
    assert calls[0][0] == "lore"
    assert any(kind == "bugzilla" for kind, _ in calls)
    store = KnownIssueStore(db)
    assert store.count() == 2
    fixes = {row["source"]: row["fix"] for row in store.list()}
    assert fixes["bugzilla:test"]["bug"] == "9"  # pointer, not comment text
