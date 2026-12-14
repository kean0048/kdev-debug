"""C accelerator parity: fast paths must match the pure-Python implementations."""

from __future__ import annotations

import pytest

from dmesg_agent import templates as tpl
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
