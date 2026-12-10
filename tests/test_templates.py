"""Message-template normalization: the stable signature shared by a log line
and the community report that quotes it."""

from __future__ import annotations

from dmesg_agent.templates import (
    normalize_template,
    template_similarity,
    templates_from_lines,
)


def test_masks_volatile_parts():
    a = normalize_template(
        "[ 1234.567890] nvme nvme0: I/O 120 QID 3 timeout, reset controller")
    b = normalize_template(
        "nvme nvme0: I/O 8 QID 5 timeout, reset controller")
    assert a == b
    assert "#" in a and "timeout" in a


def test_strips_syslog_prefix():
    assert normalize_template("kernel: EXT4-fs error (device sda1)") == \
        normalize_template("[ 9.1] EXT4-fs error (device sda1)")


def test_masks_addresses_and_ids():
    a = normalize_template("xhci_hcd 0000:00:14.0: WARN Event TRB for slot 5 ep 3")
    b = normalize_template("xhci_hcd 0000:00:1a.0: WARN Event TRB for slot 9 ep 2")
    assert a == b


def test_rejects_mostly_numeric_lines():
    assert normalize_template("[ 12.34] 0xdeadbeef 1234 5678") == ""
    assert normalize_template("") == ""
    assert normalize_template("   ") == ""


def test_templates_from_lines_ranks_by_frequency():
    lines = [
        "[ 1.0] ata1.00: failed command: READ FPDMA QUEUED",
        "[ 2.0] ata1.00: failed command: READ FPDMA QUEUED",
        "[ 3.0] ata1.00: status: { DRDY ERR }",
    ]
    tpls = templates_from_lines(lines)
    assert tpls[0] == normalize_template(
        "ata1.00: failed command: READ FPDMA QUEUED")


def test_template_similarity_exact_and_ratio():
    t = normalize_template("Bug: unable to handle page fault for address 0xdead")
    same = normalize_template("Bug: unable to handle page fault for address 0xbeef")
    other = normalize_template("Out of memory: Killed process 42 (chrome)")
    sim, exact = template_similarity([t], [same, other])
    assert exact and sim == 1.0
    sim2, exact2 = template_similarity([t], [other])
    assert not exact2 and sim2 == 0.0
    sim3, exact3 = template_similarity([], [other])
    assert not exact3 and sim3 == 0.0
