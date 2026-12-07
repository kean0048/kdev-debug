"""Cross-version signature matrix and the finding.attribution label."""

from dmesg_agent.analyze import validate_analysis
from dmesg_agent.collectors.bundle import BundleMember
from dmesg_agent.cycles import pair_cycles
from dmesg_agent.matrix import attribution_hints, build_matrix, render_matrix
from dmesg_agent.triage import find_blocks


def _member(name, path, kernel, driver=""):
    return BundleMember(path=path, name=name, kernel_version=kernel,
                        nvidia_driver=driver, bios="", lines=10)


def test_matrix_reveals_a_driver_following_signature(tmp_path):
    boot = tmp_path / "boot_intel.log"
    boot.write_text("[   1.0] iwlwifi: no suitable firmware found!\n"
                    "[   2.0] normal line\n")
    nv = tmp_path / "boot_nvidia.log"
    nv.write_text("[   1.0] NVRM: Xid (PCI:0000:01:00): 13, Graphics Exception\n"
                  "[   2.0] NVIDIA UNIX x86_64 Kernel Module 595.99.02 Release Build\n")
    members = [_member("boot_intel.log", str(boot), "6.17.0-1024"),
               _member("boot_nvidia.log", str(nv), "6.17.0-1023", "595.99.02")]
    grid = build_matrix(members)
    assert grid["gpu-nvidia"].get("boot_nvidia.log") == 1
    assert "boot_intel.log" not in grid["gpu-nvidia"]
    table = render_matrix(grid, members)
    assert "gpu-nvidia" in table and table.count("|") > 6
    hints = attribution_hints(grid, members)
    assert any("595.99.02" in h and "driver" in h.lower() for h in hints)


def test_matrix_hints_driver_version_when_both_sides_load_nvidia(tmp_path):
    a = tmp_path / "old.log"
    a.write_text("[1] NVRM: Xid 13\n[2] NVIDIA UNIX x86_64 Kernel Module 595.99.02 Release\n")
    b = tmp_path / "new.log"
    b.write_text("[1] clean boot\n[2] NVIDIA UNIX x86_64 Kernel Module 615.78.08 Release\n")
    members = [_member("old.log", str(a), "6.17", "595.99.02"),
               _member("new.log", str(b), "6.17", "615.78.08")]
    hints = attribution_hints(build_matrix(members), members)
    assert any("595.99.02" in h and "615.78.08" in h and "driver version" in h for h in hints)


def test_matrix_hints_kernel_when_no_driver_involved(tmp_path):
    a = tmp_path / "k1.log"
    a.write_text("[1] ata1.00: failed command: READ FPDMA QUEUED\n")
    b = tmp_path / "k2.log"
    b.write_text("[1] all quiet on the western front\n")
    members = [_member("k1.log", str(a), "6.17.0-1023"),
               _member("k2.log", str(b), "6.17.0-1024")]
    hints = attribution_hints(build_matrix(members), members)
    assert any("kernel" in h.lower() and "ata" in h for h in hints)


def test_matrix_inert_on_a_single_member(tmp_path):
    boot = tmp_path / "a.log"
    boot.write_text("[   1.0] NVRM: Xid 13\n")
    members = [_member("a.log", str(boot), "6.17", "595.99.02")]
    assert render_matrix(build_matrix(members), members) == ""
    assert attribution_hints(build_matrix(members), members) == []


def test_suppressed_benign_line_counts_in_no_table(tmp_path):
    """A known-benign line must be absent from blocks, cycles AND the matrix.

    All three read the same signatures; if one of them skipped suppression the
    model would be told to address a fault the other two say does not exist.
    """
    benign = "[    1.692627] i8042: Warning: Keylock active"
    assert find_blocks([benign])[0].names == ["whole-log"]
    assert pair_cycles(["[  100.0] PM: suspend entry (s2idle)", benign,
                        "[  110.0] PM: suspend exit"])[0].state == "clean"
    boot = tmp_path / "boot.log"
    boot.write_text(benign + "\n[   2.0] normal line\n")
    assert build_matrix([_member("boot.log", str(boot), "6.17")]) == {}


def _finding(attribution=None):
    f = {"title": "t", "severity": "high", "next_steps": ["do"],
         "evidence": [{"line": 1, "quote": "the real line", "why": "x"}]}
    if attribution is not None:
        f["attribution"] = attribution
    return f


CORPUS = ["the real line", "another line"]


def _validate(attribution):
    return validate_analysis({"summary": "s", "findings": [_finding(attribution)],
                              "inconclusive_concerns": [], "dismissed_concerns": []},
                             CORPUS)


def test_attribution_optional_and_lenient_when_absent():
    assert _validate(None) == []


def test_attribution_accepts_known_components():
    assert _validate("driver — present only on 595.99.02") == []
    assert _validate("kernel") == []


def test_attribution_rejects_unknown_component():
    errs = _validate("cloud-provider — nonsense")
    assert any("attribution" in e for e in errs)


def test_attribution_rejects_empty_string():
    errs = _validate("   ")
    assert any("attribution" in e for e in errs)
