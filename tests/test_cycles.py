"""Suspend/resume cycle pairing: deterministic, model-free, and the clean
cycles are mechanically checkable negative evidence.

The suspend-window excerpt is verbatim from a real ThinkPad dmesg capture
(kernel 6.17.0-1017-oem) where every fault landed inside a resume window —
the exact shape the pairing table exists to expose.
"""

from dmesg_agent.cycles import pair_cycles, render_cycles

CLEAN_CYCLE = [
    "[  100.000000] some normal line before",
    "[  649.521080] PM: suspend entry (s2idle)",
    "[  651.217190] Filesystems sync: 1.696 seconds",
    "[  657.453610] pci 0000:01:00.0: Enabling HDA controller",
    "[  657.715717] PM: suspend exit",
    "[  658.000000] rfkill: input handler enabled",
]


def test_clean_cycle_is_paired_and_empty():
    cycles = pair_cycles(CLEAN_CYCLE)
    assert len(cycles) == 1
    c = cycles[0]
    assert c.state == "clean" and c.exit_line == 5 and not c.hits
    text = render_cycles(cycles, CLEAN_CYCLE)
    assert "zero** error-signature lines" in text  # negative evidence is explicit
    assert "cycle pairing" in text.lower()


def test_real_resume_window_fault_is_attributed_to_the_cycle():
    lines = CLEAN_CYCLE + [
        "[  657.782634] igc 0000:86:00.0 enp134s0: Timeout reading IGC_PTM_STAT register",
    ]
    cycles = pair_cycles(lines)
    assert len(cycles) == 1
    assert cycles[0].state == "faulty"
    assert cycles[0].hits["driver"] == 1
    assert "IGC_PTM_STAT" in render_cycles(cycles, lines)


def test_fault_outside_any_window_is_not_counted():
    lines = ["[    4.494840] iwlwifi 0000:84:00.0: no suitable firmware found!"] + CLEAN_CYCLE
    cycles = pair_cycles(lines)
    assert len(cycles) == 1
    assert cycles[0].state == "clean"  # the boot-time firmware fault is not a resume fault


def test_incomplete_cycle_when_resume_never_completed():
    lines = CLEAN_CYCLE[:2] + [
        "[  651.217190] Filesystems sync: 1.696 seconds",
        "[  651.524619] igc 0000:86:00.0 enp134s0: Timeout reading IGC_PTM_STAT register",
    ]
    cycles = pair_cycles(lines)
    assert len(cycles) == 1
    assert cycles[0].state == "incomplete"
    assert cycles[0].exit_line is None
    assert "never completed" in render_cycles(cycles, lines)


def test_unfinished_cycle_is_not_credited_with_the_next_cycles_exit():
    """A suspend that never resumed must not borrow the NEXT cycle's exit.

    Pairing it would turn an unfinished resume into a "clean" row — a
    verifiable-absence statement the model is told it may cite.
    """
    lines = [
        "[  600.000000] PM: suspend entry (s2idle)",
        "[  601.000000] Filesystems sync: 1.000 seconds",
        "[  640.000000] PM: suspend entry (s2idle)",   # the machine suspended again
        "[  641.000000] Filesystems sync: 1.000 seconds",
        "[  650.000000] PM: suspend exit",            # belongs to cycle 2
    ]
    cycles = pair_cycles(lines)
    assert [c.state for c in cycles] == ["incomplete", "clean"]
    assert cycles[0].exit_line is None and cycles[1].exit_line == 5
    text = render_cycles(cycles, lines)
    assert "never completed" in text
    assert "Cycle 1: **zero** error-signature lines" not in text


def test_two_cycles_pair_independently():
    lines = (CLEAN_CYCLE +
             ["[  800.000000] PM: suspend entry (s2idle)",
              "[  801.000000] Filesystems sync: 1.000 seconds",
              "[  802.000000] NVRM: Xid (PCI:0000:01:00): 13, Graphics Exception",
              "[  810.000000] PM: suspend exit"])
    cycles = pair_cycles(lines)
    assert [c.state for c in cycles] == ["clean", "faulty"]
    assert cycles[0].index == 1 and cycles[1].index == 2
    assert cycles[1].hits.get("gpu-nvidia") == 1


def test_no_suspend_markers_means_no_cycles():
    assert pair_cycles(["[    0.1] Linux version 6.17", "[    0.2] boot ok"]) == []
    assert render_cycles([], []) == ""
