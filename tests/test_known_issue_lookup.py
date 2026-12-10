from types import SimpleNamespace

import pytest

from dmesg_agent.collectors.base import RawBundle
from dmesg_agent.knownissues import KnownIssueStore, classify_text
from dmesg_agent.prompts import build_messages


@pytest.fixture(autouse=True)
def _known_issue_config(monkeypatch):
    from dmesg_agent.plugins import context_known_issues as mod
    monkeypatch.setattr(mod, "load_known_issue_config", lambda: {
        "top_matches": 10, "lazy_extract": True, "max_lazy_extract": 10,
        "weights": {}})

LOG = "[456.789] nvme nvme0: I/O 12 QID 1 timeout, reset controller"


def _store_with_issue(tmp_path):
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    c = classify_text("nvme timeout", LOG)
    assert store.upsert(source="lore", source_id="m1", url="https://lore/1",
                        title="nvme: fix timeout on controller reset",
                        classification=c, root_cause="controller reset race",
                        fix={"commit": "be8e82caa685"}, confidence=0.9)
    store.set_extraction(1, symptom="nvme I/O timeout", root_cause="reset race",
                         fix={"upgrade_to": "6.12.121"}, log_snippets=[LOG],
                         confidence=0.9, model="test")
    store.close()
    return db


def _ctx(db, **over):
    ctx = SimpleNamespace(
        args=SimpleNamespace(known_issues_db=str(db), no_known_issues=False,
                            no_lazy_extract=True),
        blocks=[SimpleNamespace(start=1, end=1, names=["nvme"])],
        lines=[LOG],
        known_issues_text="",
        known_issues=[],
        log=lambda *a: None,
    )
    for key, value in over.items():
        setattr(ctx, key, value)
    return ctx


def test_known_issue_lookup_injects_matches(tmp_path):
    from dmesg_agent.plugins.context_known_issues import known_issues
    db = _store_with_issue(tmp_path)
    ctx = _ctx(db)
    known_issues(ctx)
    assert ctx.known_issues and ctx.known_issues[0]["id"] == 1
    text = ctx.known_issues_text
    assert "nvme: fix timeout on controller reset" in text
    assert "Known cause: reset race" in text
    assert "upgrade_to=6.12.121" in text
    assert "https://lore/1" in text


def test_known_issue_lookup_noop_without_store_or_when_disabled(tmp_path):
    from dmesg_agent.plugins.context_known_issues import known_issues
    missing = _ctx(tmp_path / "missing.db")
    known_issues(missing)
    assert missing.known_issues_text == ""
    assert missing.known_issues_meta["status"] == "no-store"
    db = _store_with_issue(tmp_path)
    ctx = _ctx(db, args=SimpleNamespace(known_issues_db=str(db),
                                        no_known_issues=True,
                                        no_lazy_extract=True))
    known_issues(ctx)
    assert ctx.known_issues_text == ""
    assert ctx.known_issues == []
    assert ctx.known_issues_meta["status"] == "disabled"


def test_recall_classifies_each_block_separately(tmp_path):
    from dmesg_agent.plugins.context_known_issues import known_issues
    line = ("[    7.810218] iwlwifi 0000:09:00.0: Direct firmware load for "
            "iwlwifi-gl-c0-fm-c0-c102.ucode failed with error -2")
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    store.upsert(source="lore", source_id="iw1", url="https://lore/iw",
                 title="iwlwifi BE200: linux-firmware lacks the ucode",
                 classification=classify_text("", line),
                 root_cause="linux-firmware package is too old")
    store.close()
    lines = ["[    2.644343] ACPI: thermal: Thermal Zone [THM0] (65 C)", line]
    ctx = SimpleNamespace(
        args=SimpleNamespace(known_issues_db=str(db), no_known_issues=False),
        blocks=[SimpleNamespace(start=1, end=1, names=["thermal"]),
                SimpleNamespace(start=2, end=2, names=["firmware"])],
        lines=lines, known_issues_text="", known_issues=[],
        known_issues_meta={}, log=lambda *a: None)
    known_issues(ctx)
    assert ctx.known_issues, "the firmware block must still be matched"
    top = ctx.known_issues[0]
    assert top["block"] == "L2-2"
    assert top["fault_class"] == "firmware"


def test_post_attaches_recall_trace_and_model_usage():
    from dmesg_agent.plugins.context_known_issues import known_issues_trace
    ctx = SimpleNamespace(
        result={"known_issue_usage": [
            {"id": 1, "used": "rejected", "why": "target mode, not host nvme"}]},
        known_issues_meta={"status": "matched", "store": "db",
                           "matches": [{"id": 1}]})
    known_issues_trace(ctx)
    trace = ctx.result["known_issues"]
    assert trace["usage"][0]["used"] == "rejected"
    disabled = SimpleNamespace(result={},
                               known_issues_meta={"status": "disabled"})
    known_issues_trace(disabled)
    assert "known_issues" not in disabled.result


def test_recall_writes_match_feedback(tmp_path):
    from dmesg_agent.plugins.context_known_issues import known_issues
    db = _store_with_issue(tmp_path)
    known_issues(_ctx(db))
    store = KnownIssueStore(db)
    row = store.get(1)
    assert row["match_count"] == 1
    assert row["last_matched_at"]
    store.close()


def test_post_hook_writes_applied_usage_back(tmp_path):
    from dmesg_agent.plugins.context_known_issues import known_issues_trace
    db = _store_with_issue(tmp_path)
    ctx = SimpleNamespace(
        result={"known_issue_usage": [
            {"id": 1, "used": "applied", "why": "the reset race matches"},
            {"id": 1, "used": "considered", "why": "ignored"},
            {"id": 2, "used": "applied", "why": "ghost record"},
        ]},
        known_issues_meta={"status": "matched", "store": str(db),
                           "matches": [{"id": 1}]})
    known_issues_trace(ctx)
    store = KnownIssueStore(db)
    assert store.get(1)["use_count"] == 1  # applied only, counted once
    assert store.get(1)["last_used_at"]
    store.close()


def test_unextracted_record_is_still_recalled_as_a_lead(tmp_path):
    from dmesg_agent.plugins.context_known_issues import known_issues
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    c = classify_text("nvme timeout", LOG)
    store.upsert(source="lore", source_id="m1", url="https://lore/1",
                 title="nvme: report of the same timeout", classification=c)
    store.close()
    ctx = _ctx(db)
    known_issues(ctx)
    assert ctx.known_issues and ctx.known_issues[0]["extracted"] == 0
    assert "report only" in ctx.known_issues_text


def test_version_tagged_docs_are_filtered_to_the_reported_version(tmp_path):
    from dmesg_agent.plugins.context_known_issues import known_issues
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    c = classify_text("nvme timeout", LOG)
    for version in ("RHEL 10.2", "RHEL 10.3"):
        store.upsert(source="redhat-docs", source_id=f"doc-{version}",
                     url="https://docs.redhat.com/x",
                     title=f"nvme timeout on {version}", classification=c,
                     version_tag=version, status="known")
    store.close()
    ctx = _ctx(db, issue_text="Reporter is on RHEL 10.3; nvme resets",
               bundle=SimpleNamespace(distro="Red Hat Enterprise Linux 10.2"))
    known_issues(ctx)
    assert len(ctx.known_issues) == 1
    assert ctx.known_issues[0]["version_tag"] == "RHEL 10.3"
    assert "RHEL 10.3" in ctx.known_issues_text


def test_lazy_extraction_distills_unextracted_match(tmp_path, monkeypatch):
    from dmesg_agent.plugins import context_known_issues as mod
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    store.upsert(source="lore", source_id="m1", url="https://lore/1",
                 title="nvme: report of the same timeout",
                 classification=classify_text("nvme timeout", LOG))
    store.close()
    ctx = _ctx(db, args=SimpleNamespace(
        known_issues_db=str(db), no_known_issues=False,
        no_lazy_extract=False, provider=None, base_url=None,
        model=None, api_key=None))
    monkeypatch.setattr(mod, "fetch_source",
                        lambda row, cache=None: ("src title", LOG))
    monkeypatch.setattr(mod, "extract_issue", lambda client, title, body: {
        "symptom": "sym", "root_cause": "lazy cause",
        "fix": {"commit": "abc1234"}, "log_snippets": [], "confidence": 0.9})
    monkeypatch.setattr(mod, "Client",
                        lambda cfg: SimpleNamespace(last_model="test"))
    monkeypatch.setattr(mod, "load_config", lambda **kw: object())
    mod.known_issues(ctx)
    assert ctx.known_issues[0]["extracted"] == 1
    assert "lazy cause" in ctx.known_issues_text


def test_known_issues_prompt_block_is_marked_not_evidence():
    msgs = build_messages(RawBundle(dmesg_text=""), "1: x",
                          known_issues_text="- #1 [storage/nvme] example")
    user = msgs[-1]["content"]
    assert "Known issues from the community knowledge base" in user
    assert "NOT evidence from this host" in user
    assert "- #1 [storage/nvme] example" in user
    assert "known_issue_usage" in user
    assert "external lead" in user


def test_known_issues_plugin_registered_and_flags_parse():
    from dmesg_agent import plugins as pf
    from dmesg_agent.cli import build_parser
    pf.registry.reset()
    pf.load_plugins()
    assert pf.registry.named("context", "known_issues") is not None
    args = build_parser().parse_args(["--file", "x", "--known-issues-db",
                                      "/tmp/ki.db", "--no-known-issues"])
    assert args.known_issues_db == "/tmp/ki.db"
    assert args.no_known_issues is True


def test_lazy_extract_budget_bounds_first_diagnosis(tmp_path, monkeypatch):
    from dmesg_agent.plugins import context_known_issues as mod
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    store.upsert(source="lore", source_id="m1", url="https://lore/1",
                 title="nvme: report of the same timeout",
                 classification=classify_text("nvme timeout", LOG))
    ctx = _ctx(db, args=SimpleNamespace(
        known_issues_db=str(db), no_known_issues=False,
        no_lazy_extract=False, provider=None, base_url=None,
        model=None, api_key=None))
    fetches = []

    def fake_fetch(row, cache=None):
        fetches.append(row)
        return "t", LOG

    monkeypatch.setattr(mod, "fetch_source", fake_fetch)
    monkeypatch.setattr(
        mod, "extract_issue",
        lambda client, title, body: pytest.fail("budget exceeded but extraction ran"))
    monkeypatch.setattr(mod, "Client", lambda cfg: SimpleNamespace(last_model="t"))
    monkeypatch.setattr(mod, "load_config", lambda **kw: object())
    marks = iter([0.0, 10.0])  # deadline 0+1s; the loop check already exceeds it
    monkeypatch.setattr(mod.time, "monotonic", lambda: next(marks, 100.0))
    matches = [store.get_by_source_id("lore", "m1")]
    out = mod._lazy_extract(ctx, store, matches, {
        "lazy_extract": True, "max_lazy_extract": 10,
        "lazy_extract_budget": 1})
    assert fetches == [] and out is matches


def test_lazy_extract_failure_skips_only_that_record(tmp_path, monkeypatch):
    from dmesg_agent.plugins import context_known_issues as mod
    db = tmp_path / "ki.db"
    store = KnownIssueStore(db)
    # two distinct fingerprints, else the second upsert merges into the first
    assert store.upsert(source="lore", source_id="m1", url="",
                        title="nvme timeout report",
                        classification=classify_text("nvme timeout", LOG))
    assert store.upsert(source="lore", source_id="m2", url="",
                        title="oom kill report",
                        classification=classify_text(
                            "Out of memory: Killed process 1234 (chrome)",
                            "[  123.456] Out of memory: Killed process 1234 (chrome)"))
    store.close()
    store = KnownIssueStore(db)
    matches = [{"id": r["id"], "extracted": 0, "title": r["title"], "fix": {}}
               for r in sorted(store.list(), key=lambda r: r["id"])]
    calls: list = []

    def fake_extract(client, title, body, retries=0):
        calls.append(title)
        if len(calls) == 1:
            raise RuntimeError("endpoint hiccup")
        return {"symptom": "s", "root_cause": "r", "fix": {},
                "log_snippets": [], "confidence": 0.5}

    monkeypatch.setattr(mod, "fetch_source", lambda row, cache=None: ("sub", "body"))
    monkeypatch.setattr(mod, "extract_issue", fake_extract)
    monkeypatch.setattr(mod, "Client", lambda cfg: SimpleNamespace(last_model="t"))
    monkeypatch.setattr(mod, "load_config", lambda **kw: object())
    ctx = SimpleNamespace(args=SimpleNamespace(
        no_lazy_extract=False, lazy_extract=True, provider=None,
        base_url=None, model=None, api_key=None))
    cfg = {"lazy_extract": True, "max_lazy_extract": 5}
    out = mod._lazy_extract(ctx, store, matches, cfg)
    assert len(calls) == 2  # the first failure did not stop the second
    assert out[0]["extracted"] == 0 and out[1]["extracted"] == 1
    store.close()
