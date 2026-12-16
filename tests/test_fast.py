"""C accelerator parity: fast paths must match the pure-Python implementations."""

from __future__ import annotations

from pathlib import Path as _P

import pytest

import dmesg_agent.knownissues as ki
from dmesg_agent import templates as tpl
from dmesg_agent import triage
from dmesg_agent import verify as ver

SAMPLES = [
    "[ 1234.567890] nvme nvme0: I/O 120 QID 3 timeout, reset controller",
    "kernel: EXT4-fs error (device sda1)",
    "[  412.555000] amdgpu 0000:03:00.0: amdgpu: GPU reset(1) began",
    "xhci_hcd 0000:00:14.0: WARN Event TRB for slot 5 ep 3",
    "ata6: failed command: READ FPDMA QUEUED 0xdeadbeef 00:1f.2 12:34:56:78:9a:bc",
    "blk_update_request: I/O error, dev sda, sector 123456 op 0x1:(WRITE) 10ms 2.5us 3.14",
    "WARNING: CPU: 2 PID: 123 at drivers/net/x.c:42 func+0x1a/0x20",
    "uuid 12345678-1234-1234-1234-1234567890ab and 10:20:30:40:50:60",
    "   [   12.345] nested [x] prefix value 100.5% and 2s",
    "",
    "12.34",
]

PY_SAMPLES = [
    ("[Mon Dec  7 20:55:08 2026] systemd[1]: Started foo.", None),
    ("  [ 1.2] [drm] error At 3.5%", None),
    ("unicode â€” dash", None),  # non-ASCII falls back to Python
]


def test_fast_normalize_template_matches_python():
    for line in SAMPLES + [s for s, _ in PY_SAMPLES]:
        assert tpl.normalize_template(line) == tpl._normalize_template_py(line), line


def test_fast_normalize_log_line_matches_python():
    for line in SAMPLES + [s for s, _ in PY_SAMPLES]:
        expected = " ".join(ver._TS_RE.sub("", line).split()).casefold()
        assert ver.normalize(line) == expected, line


def test_python_fallback_when_extension_is_disabled(monkeypatch):
    monkeypatch.setattr(tpl, "_fast_mod", None)
    monkeypatch.setattr(ver, "_fast_mod", None)
    assert tpl.normalize_template(SAMPLES[0]) == tpl._normalize_template_py(SAMPLES[0])
    assert ver.normalize(SAMPLES[0]) == " ".join(
        ver._TS_RE.sub("", SAMPLES[0]).split()).casefold()


def test_fast_extension_imports_when_built():
    try:
        from dmesg_agent import _fast
    except ImportError:
        pytest.skip("C extension not built in this environment")
    assert _fast.normalize_template(SAMPLES[0]).startswith("nvme nvme0")


# ---------------------------------------------------------------------
# triage prefilter: the required-literal gate (C or pure Python) must
# never contradict the full 36-regex pass — checked against every line
# of every eval fixture, which covers all signature families.
# ---------------------------------------------------------------------

_CASES = _P(__file__).resolve().parents[1] / "evals" / "cases"


def _fixture_lines() -> list[str]:
    lines: list[str] = []
    for log in sorted(_CASES.glob("*/log.txt")):
        lines.extend(log.read_text(encoding="utf-8",
                                   errors="replace").splitlines())
    assert len(lines) > 2000, "fixture corpus unexpectedly small"
    lines += ["Unicode — dash EXT4-fs error x", "no ascii here at all"]
    return lines


def test_triage_gate_matches_full_regex_pass():
    for line in _fixture_lines():
        assert triage.match_names(line) == triage._match_names_ungated(line), line


def test_triage_py_fallback_matches_full_regex_pass(monkeypatch):
    monkeypatch.setattr(triage, "_fast_mod", None)
    for line in _fixture_lines():
        assert triage.match_names(line) == triage._match_names_ungated(line), line


def test_triage_level_fallback_screen_parity(tmp_path, monkeypatch):
    clean = ["[  12.000000] random: crng init done",
             "[  13.000000] usb 1-2: new high-speed USB device",
             "[  14.000000] systemd-failed? no. an error occurred here",
             "[  15.000000] all quiet"]
    assert len(clean[2])  # a line carrying only level wording
    gated = triage.find_blocks(clean)
    monkeypatch.setattr(triage, "_fast_mod", None)
    plain = triage.find_blocks(clean)
    assert [(b.start, b.end, b.names) for b in gated] == \
           [(b.start, b.end, b.names) for b in plain]
    assert any("level-keyword" in b.names for b in gated)


# ---------------------------------------------------------------------
# search_multi C gate: adversarial store rows (escaped quotes, numeric
# array elements, mixed unicode, duplicates, NULL/empty columns,
# versioned docs) must score identically with and without the gate.
# ---------------------------------------------------------------------

_KB_COLS = ("source", "source_id", "subsystem", "fault_class", "fingerprint",
            "core_json", "tokens_json", "templates_json", "title",
            "root_cause", "fix_json", "confidence", "status", "ingested_at",
            "symptom", "log_snippets_json", "extracted", "source_date",
            "version_tag", "urls_json")


def _seed_kb(store) -> None:
    rows = [
        ("lore", "m1", "storage", "ata", "FPA", "{}",
         '["ata", "error", "nvme", "reset", "timeout"]',
         '["ata#: exception err, hardresetting link"]',
         "ata link failure", "cable seating", '{"commit": "abc123def"}',
         0.7, "candidate", "2026-01-01T00:00:00+00:00", "link reset",
         "[]", 1, "2026-05-01", "", "[]"),
        ("lore", "m2", "storage", "io-error", "FPB", "{}",
         '["blk_update_request", "I/O error", "dev \\"sdb\\""]',
         '["blk_update_request: I/O error, dev #, sector # op #(write)"]',
         "[PATCH] io error fix", "flush race", "{}",
         0.6, "fixed", "2026-01-01T00:00:00+00:00", "i/o error",
         "[]", 1, "2026-05-02", "", '["http://x"]'),
        ("lore", "m3", "storage", "ata", "FPC", "{}",
         '["caf\\u00e9", "ata", "error"]',  # \u escape: C must fall back
         '["café ata error"]',
         "unicode row", "", "{}", 0.5, "candidate",
         "2026-01-01T00:00:00+00:00", "", "[]", 0, "2026-05-03", "", "[]"),
        ("lore", "m4", "gpu", "gpu-nvidia", "FPD", "{}",
         '["nvrm", "xid", "error"]', "",  # empty templates_json
         "nvrm row", "x", "{}", 0.5, "candidate",
         "2026-01-01T00:00:00+00:00", "", "[]", 1, "2026-05-04", "", "[]"),
        ("lore", "m5", "storage", "ata", "FPE", "{}",
         '["ata", "error", "reset"]',  # empty-string templates
         "",  "empty tpl row", "x", "{}", 0.5, "candidate",
         "2026-01-01T00:00:00+00:00", "", "[]", 1, "2026-05-05", "", "[]"),
        ("launchpad", "lp1", "storage", "io-error", "FPF", "{}",
         '["ata", "error", "timeout", "reset", "nvme"]',
         '["ata#: exception err, hardresetting link"]',
         "tracker dup tokens", "x", '{"commit": "9ff"}', 0.9, "fixed",
         "2026-01-01T00:00:00+00:00", "", "[]", 1, "bad-date", "", "[]"),
        ("lore", "m7", "storage", "ata", "FPG", "{}",
         '["ata", "error"]',
         '["ata#: exception err, hardresetting link"]',
         "versioned 6.2 row", "x", "{}", 0.5, "candidate",
         "2026-01-01T00:00:00+00:00", "", "[]", 1, "2026-05-07", "6.2", "[]"),
        ("lore", "m8", "storage", "ata", "FPH", "{}",
         '["ata", "error"]',
         '["café ata error", "ata#: exception err, hardresetting link"]',
         "versioned 6.1 row", "x", "{}", 0.5, "candidate",
         "2026-01-01T00:00:00+00:00", "", "[]", 1, "2026-05-08", "6.1", "[]"),
    ]
    ins = ("INSERT INTO known_issues (" + ", ".join(_KB_COLS) + ") VALUES ("
           + ",".join("?" * len(_KB_COLS)) + ")")
    store._conn.executemany(ins, rows)
    store._conn.commit()


def test_kb_gate_parity(tmp_path, monkeypatch):
    store = ki.KnownIssueStore(tmp_path / "kb.db")
    _seed_kb(store)
    query = [("", dict(fingerprint="FPA",
                       fault_classes=["ata", "io-error"],
                       subsystems=["storage", "gpu"],
                       tokens=["ata", "error", "reset", "nvme", "timeout",
                               "café", 'dev "sdb"'],
                       has_log=True, has_dev=True, has_codes=False,
                       templates=["ata#: exception err, hardresetting link",
                                  "café ata error"]))]
    limited = dict(limit=20, version_filter="6.1")
    gated = store.search_multi(query, **limited)
    monkeypatch.setattr(ki, "_gate_fast", None)
    plain = store.search_multi(query, **limited)
    assert gated and len(gated) >= 4, "parity test must actually match rows"
    assert gated == plain
    store.close()


def test_kb_gate_parity_no_query_terms(tmp_path, monkeypatch):
    store = ki.KnownIssueStore(tmp_path / "kb.db")
    _seed_kb(store)
    query = [("", dict(fingerprint="", fault_classes=[], subsystems=[],
                       tokens=[], has_log=False, has_dev=False,
                       has_codes=False, templates=[]))]
    assert store.search_multi(query, limit=10) == []
    monkeypatch.setattr(ki, "_gate_fast", None)
    assert store.search_multi(query, limit=10) == []
    store.close()


def test_kb_gate_parity_unicode_query(tmp_path, monkeypatch):
    store = ki.KnownIssueStore(tmp_path / "kb.db")
    _seed_kb(store)
    query = [("q", dict(fingerprint="", fault_classes=["ata"],
                        subsystems=[], tokens=["café", "ata"],
                        has_log=False, has_dev=False, has_codes=False,
                        templates=["café ata error"]))]
    gated = store.search_multi(query, limit=10)
    monkeypatch.setattr(ki, "_gate_fast", None)
    plain = store.search_multi(query, limit=10)
    assert gated == plain
    assert gated
    store.close()
