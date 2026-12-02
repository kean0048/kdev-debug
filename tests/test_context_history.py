"""The history context plugin: graceful degradation and the confirmed-case fast path."""

from types import SimpleNamespace

from dmesg_agent.knowledge import KnowledgeError
from dmesg_agent.plugins import context_history


class _Ctx:
    def __init__(self, no_knowledge=False):
        self.args = SimpleNamespace(no_knowledge=no_knowledge, knowledge_db=None)
        self.host = "host-1"
        self.blocks = [SimpleNamespace(start=1, end=2)]
        self.lines = ["[1] err one", "[2] err two"]
        self.history_text = ""
        self.known_cases = []
        self.known_case = None
        self.messages = []

    def log(self, *parts):
        self.messages.append(parts)


def _case(case_id, title):
    return {"case_id": case_id, "tier": "exact", "score": 0.9, "title": title,
            "subsystem": "storage", "root_cause": "disk dying", "occurrences": 3,
            "last_seen": "2026-12-01T00:00:00Z"}


def test_no_knowledge_returns_before_any_lookup(monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("knowledge must not be consulted")
    monkeypatch.setattr(context_history, "host_history", boom)
    ctx = _Ctx(no_knowledge=True)
    context_history.history(ctx)
    assert ctx.history_text == "" and ctx.known_cases == []


def test_lookup_failures_are_warnings(monkeypatch, capsys):
    def fail(*a, **kw):
        raise KnowledgeError("db is corrupt")
    monkeypatch.setattr(context_history, "host_history", fail)
    monkeypatch.setattr(context_history, "find_confirmed_cases", fail)
    ctx = _Ctx()
    context_history.history(ctx)
    err = capsys.readouterr().err
    assert "case history unavailable" in err
    assert "confirmed-case lookup failed" in err
    assert ctx.known_cases == []


def test_history_only(monkeypatch):
    monkeypatch.setattr(context_history, "host_history", lambda *a, **kw: {"runs": []})
    monkeypatch.setattr(context_history, "render_history", lambda h: "PRIOR RUNS")
    monkeypatch.setattr(context_history, "find_confirmed_cases",
                        lambda *a, **kw: [])
    ctx = _Ctx()
    context_history.history(ctx)
    assert ctx.history_text == "PRIOR RUNS"
    assert ctx.known_case is None
    assert ctx.messages and "prior case history" in ctx.messages[-1][1]


def test_confirmed_case_enables_fast_path(monkeypatch):
    monkeypatch.setattr(context_history, "host_history", lambda *a, **kw: {"runs": []})
    monkeypatch.setattr(context_history, "render_history", lambda h: "PRIOR")
    monkeypatch.setattr(context_history, "find_confirmed_cases",
                        lambda *a, **kw: [_case(7, "nvme timeout"),
                                          _case(9, "disk full")])
    ctx = _Ctx()
    context_history.history(ctx)
    assert ctx.known_case["case_id"] == 7
    assert "case #7" in ctx.history_text and "case #9" in ctx.history_text
    assert "prior verdicts, not evidence" in ctx.history_text
    assert "Judge only the delta" in ctx.history_text
    assert any("fast path" in m[1] for m in ctx.messages)
