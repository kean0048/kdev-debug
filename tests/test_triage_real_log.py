"""Triage measured against real machine logs, not synthetic snippets.

Excerpts are verbatim lines from two dmesg captures of a Lenovo ThinkPad
(kernel 6.17.0-1017-oem, one plain boot and one suspend/resume). The first
version of the prefilter matched boot chatter — thermal governor registration,
"AER: enabled with IRQ", i8042 Keylock — while dropping the faults the user
actually reported: an exFAT volume left dirty, a missing SOF audio topology,
a Wi-Fi 7 card with no usable firmware, i915 fetch failures and igc register
timeouts after resume.

A false positive here is not free: every selected signature becomes a signal
the analysis is required to address, so benign chatter forces the model to
invent a finding or a dismissal for it.
"""

from dmesg_agent.triage import find_blocks

# --- healthy boot chatter: must not select a segment -----------------------

NOISE = [
    "[    0.142347] CPU0: Thermal monitoring enabled (TM1)",
    "[    0.162701] thermal_sys: Registered thermal governor 'fair_share'",
    "[    0.162701] thermal_sys: Registered thermal governor 'step_wise'",
    "[    1.647590] thermal LNXTHERM:00: registered as thermal_zone0",
    "[    1.647592] ACPI: thermal: Thermal Zone [THM0] (66 C)",
    "[    4.457005] proc_thermal_pci 0000:00:04.0: enabling device (0000 -> 0002)",
    "[    0.841688] acpi PNP0A08:00: _OSC: OS supports [ExtendedConfig ASPM ClockPM Segments MSI EDR HPX-Type3]",
    "[    0.842926] acpi PNP0A08:00: _OSC: OS now controls [PCIeHotplug SHPCHotplug PME AER PCIeCapability LTR DPC]",
    "[    1.596475] pcieport 0000:00:01.0: AER: enabled with IRQ 124",
    "[    1.596779] pcieport 0000:00:06.0: PME: Signaling with IRQ 125",
    "[    1.692627] i8042: Warning: Keylock active",
    "[    4.903366] i915 0000:00:02.0: vgaarb: VGA decodes changed: olddecodes=io+mem,decodes=none:owns=io+mem",
    "[    4.058354] loop0: detected capacity change from 0 to 8",
    "[    8.817705] cs42l43 sdw:0:0:01fa:4243:01: supply vdd-p not found, using dummy regulator",
    "[    9.234472] cs35l56 sdw:0:2:01fa:3556:01:0: supply VDD_B not found, using dummy regulator",
]


def test_healthy_boot_chatter_selects_nothing():
    blocks = find_blocks(NOISE)
    assert blocks[0].names == ["whole-log"], \
        f"boot chatter must not be triaged as suspicious: {blocks[0].names}"


def test_substring_hang_does_not_match_changed():
    # "changed" contains "hang"; the GPU patterns must be word-bounded
    names = {n for b in find_blocks([
        "[    4.903366] i915 0000:00:02.0: vgaarb: VGA decodes changed: "
        "olddecodes=io+mem,decodes=none:owns=io+mem"]) for n in b.names}
    assert names == {"whole-log"}


# --- real faults: must select a segment with the right name ----------------

FAULTS = [
    ("[  559.347034] exFAT-fs (sda1): Volume was not properly unmounted. "
     "Some data may be corrupt. Please run fsck.", "fs-error"),
    ("[    9.233970] sof_sdw sof_sdw: Failed to open topology file: "
     "intel/sof-ace-tplg/sof-arl-dmic-2ch-id3.tplg, you might need to", "firmware"),
    ("[    4.607604] Bluetooth: hci0: Failed to read codec capabilities (-95)", "driver"),
    ("[    4.457086] spi-nor spi0.0: unrecognized JEDEC id bytes: f7 f0 30 09 03 00", "driver"),
    ("[   12.660197] i915 0000:00:02.0: [drm] Selective fetch area calculation "
     "failed in pipe A", "gpu-intel"),
    ("[  657.782634] igc 0000:86:00.0 enp134s0: Timeout reading IGC_PTM_STAT register",
     "driver"),
    ("[    4.494840] iwlwifi 0000:84:00.0: no suitable firmware found!", "firmware"),
]


def test_real_faults_are_triaged():
    for line, expected in FAULTS:
        names = {n for b in find_blocks([line]) for n in b.names}
        assert expected in names, f"{expected} not selected for: {line}\n  got {names}"


def test_unclean_filesystem_and_resume_timeout_land_in_one_boot_log():
    """The two faults a user would report, inside a realistic surrounding log."""
    lines = [
        "[    0.142347] CPU0: Thermal monitoring enabled (TM1)",
        "[    1.596475] pcieport 0000:00:01.0: AER: enabled with IRQ 124",
        "[    4.494840] iwlwifi 0000:84:00.0: no suitable firmware found!",
        "[  559.347034] exFAT-fs (sda1): Volume was not properly unmounted. "
        "Some data may be corrupt. Please run fsck.",
        "[  657.782634] igc 0000:86:00.0 enp134s0: Timeout reading IGC_PTM_STAT register",
    ]
    names = {n for b in find_blocks(lines) for n in b.names}
    assert {"firmware", "fs-error", "driver"} <= names
    assert "thermal" not in names and "pcie-aer" not in names


# --- the synthetic cases must keep working --------------------------------

def test_synthetic_thermal_and_aer_cases_still_match():
    thermal = "[   40.000000] CPU3: Core temperature above threshold, cpu clock throttled (total events = 1)"
    aer = "[   12.000000] pcieport 0000:00:01.0: AER: Corrected error received: 0000:00:01.0"
    gpu = "[  412.555000] amdgpu 0000:03:00.0: amdgpu: GPU reset(1) began"
    for line, expected in ((thermal, "thermal"), (aer, "pcie-aer"), (gpu, "gpu-amd")):
        names = {n for b in find_blocks([line]) for n in b.names}
        assert expected in names, f"{expected} lost for {line}: {names}"
