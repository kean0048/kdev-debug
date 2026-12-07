"""Issue bundle: one directory, many artifacts, provenance per member."""

import gzip
import json

import pytest

from dmesg_agent.collectors.bundle import load_bundle, render_bundle_provenance
from dmesg_agent.errors import CollectError

BOOT = (
    "[    0.000000] Linux version 6.17.0-1024-oem (buildd@host) #17-Ubuntu SMP\n"
    "[    4.494840] iwlwifi 0000:84:00.0: no suitable firmware found!\n"
    "[  100.000000] PM: suspend entry (s2idle)\n"
    "[  101.000000] Filesystems sync: 1.000 seconds\n"
    "[  107.000000] PM: suspend exit\n"
    "[  108.000000] rfkill: input handler enabled\n"
)
RESUME = (
    "[    0.000000] Linux version 6.17.0-1023-oem (buildd@host) #16-Ubuntu SMP\n"
    "[  300.000000] PM: suspend entry (s2idle)\n"
    "[  301.000000] Filesystems sync: 1.000 seconds\n"
    "[  307.000000] PM: suspend exit\n"
    "[  307.782634] igc 0000:86:00.0 enp134s0: Timeout reading IGC_PTM_STAT register\n"
    "[  400.000000] NVRM: Xid (PCI:0000:02:00): 13, Graphics Exception\n"
    "[  500.000000] NVIDIA UNIX x86_64 Kernel Module 595.99.02 Release Build\n"
)


def _make_bundle(tmp_path):
    (tmp_path / "dmesg_boot.log").write_text(BOOT)
    (tmp_path / "dmesg_resume.log").write_text(RESUME)
    # a gzipped member is transparently decompressed by the package loader
    with gzip.open(tmp_path / "journal.gz", "wt") as f:
        f.write("[    0.000000] Linux version 6.17.0-1024-oem\n"
                "[   50.000000] usb 3-3: USB disconnect, device number 2\n")
    (tmp_path / "screenshot.png").write_bytes(b"\x89PNG\r\nbinary")
    (tmp_path / "issue.json").write_text(json.dumps({
        "fields": {"summary": "display corruption after resume",
                   "description": "花屏 at login screen, ~10% of resume cycles"}}))
    return tmp_path


def test_bundle_picks_largest_as_main_and_tags_provenance(tmp_path):
    _make_bundle(tmp_path)
    ib = load_bundle(str(tmp_path))
    # both logs are ~7 lines; boot log wins the first-max tie deterministically
    assert ib.bundle.source.startswith("bundle:")
    assert len(ib.members) == 3  # two logs + one gz; png and issue.json are not logs
    kernels = {m.kernel_version for m in ib.members}
    assert any(k.startswith("6.17.0-1024") for k in kernels)
    drivers = {m.nvidia_driver for m in ib.members}
    assert "595.99.02" in drivers  # NVIDIA version detected inside the resume log
    assert any(m.is_main for m in ib.members)
    assert len(ib.extra_sources) == 2  # the two non-main members joined the corpus


def test_bundle_binary_and_issue_doc_separation(tmp_path):
    _make_bundle(tmp_path)
    ib = load_bundle(str(tmp_path))
    assert any("screenshot.png" in s for s in ib.skipped)
    # the reporter text is issue context, never a corpus member
    assert "display corruption" in ib.issue_text
    for _label, body in ib.extra_sources:
        assert "display corruption" not in body


def test_issue_json_is_pulled_apart(tmp_path):
    _make_bundle(tmp_path)
    ib = load_bundle(str(tmp_path))
    assert "**Summary:**" in ib.issue_text or "Summary" in ib.issue_text
    assert "花屏" in ib.issue_text


def test_provenance_table_renders(tmp_path):
    _make_bundle(tmp_path)
    ib = load_bundle(str(tmp_path))
    table = render_bundle_provenance(ib.bundle)
    assert "kernel" in table and "nvidia" in table.lower()
    assert "595.99.02" in table


def test_bundle_needs_a_directory(tmp_path):
    f = tmp_path / "notadir"
    f.write_text("x")
    with pytest.raises(CollectError):
        load_bundle(str(f))


def test_empty_bundle_errors(tmp_path):
    (tmp_path / "a.png").write_bytes(b"\x89PNG")
    with pytest.raises(CollectError):
        load_bundle(str(tmp_path))
