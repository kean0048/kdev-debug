"""Cross-version signature matrix: which fault signature appears in which bundle member.

A root cause that follows a *driver* shows up in every artifact that ships that
driver version and in none that doesn't; a root cause that follows the *kernel*
does the opposite. This module computes that association deterministically —
it runs the triage signatures over every bundle member and reports the grid, so
the model reasons from a measured pattern instead of asserting one.

It is context, never evidence: the matrix says "this signature appears in these
artifacts/versions", which is a lead to interpret, not a log quote.
"""

from __future__ import annotations

from .collectors.bundle import BundleMember
from .collectors.packages import load_offline_input
from .triage import SIGNATURES

MAX_ROWS = 24


def signature_presence(member: BundleMember) -> dict[str, int]:
    """Triage-signature hit counts over one bundle member's kernel log."""
    try:
        pkg = load_offline_input(member.path)
    except Exception:
        return {}
    counts: dict[str, int] = {}
    for line in pkg.bundle.dmesg_text.splitlines():
        for name, pat in SIGNATURES:
            if pat.search(line):
                counts[name] = counts.get(name, 0) + 1
    return counts


def build_matrix(members: list[BundleMember]) -> dict[str, dict[str, int]]:
    """signature -> {member.name -> count} for every signature seen anywhere."""
    grid: dict[str, dict[str, int]] = {}
    for m in members:
        for name, count in signature_presence(m).items():
            grid.setdefault(name, {})[m.name] = count
    return grid


def render_matrix(grid: dict[str, dict[str, int]], members: list[BundleMember],
                  max_chars: int = 3_000) -> str:
    """Render the grid plus the per-signature 'follows which variable' hint."""
    if not grid or len(members) < 2:
        return ""
    names = [m.name for m in members]
    # order rows by how many members contain the signature (mixed-presence first is
    # the interesting signal), then alphabetically for determinism
    ordered = sorted(grid, key=lambda s: (len(grid[s]), s))
    out: list[str] = [
        "## Cross-version signature matrix (rule-extracted; a lead, NOT evidence)",
        "",
        "How often each fault signature appears in each bundle artifact. A signature "
        "that follows the NVIDIA driver / kernel / BIOS shows a version-aligned pattern "
        "here; use it to reason about *which component* owns the defect, but never cite "
        "this table as evidence — cite the underlying log line.",
        "",
        "| signature | " + " | ".join(names) + " |",
        "|---" * (len(names) + 1) + "|",
    ]
    shown = 0
    for sig in ordered:
        if shown >= MAX_ROWS:
            out.append(f"| … {len(ordered) - shown} more signature(s) omitted | "
                       + " | ".join(["…"] * len(names)) + " |")
            break
        row = grid[sig]
        cells = [str(row.get(n, 0) or "–") for n in names]
        out.append(f"| {sig} | " + " | ".join(cells) + " |")
        shown += 1
    text = "\n".join(out)
    if len(text) > max_chars:
        text = text[:max_chars].rsplit("\n", 1)[0] + "\n... (matrix truncated) ..."
    return text


def attribution_hints(grid: dict[str, dict[str, int]],
                      members: list[BundleMember]) -> list[str]:
    """Where a signature clearly tracks one variable, name the candidate owner."""
    hints: list[str] = []
    if len(members) < 2:
        return hints
    for sig, row in grid.items():
        present = {n for n, c in row.items() if c}
        if not present or len(present) >= len(members):
            continue  # interesting only when present in SOME artifacts, not all
        pm = [m for m in members if m.name in present]
        am = [m for m in members if m.name not in present]
        pm_drv = {m.nvidia_driver for m in pm if m.nvidia_driver}
        am_drv = {m.nvidia_driver for m in am if m.nvidia_driver}
        pm_all_drv = all(m.nvidia_driver for m in pm)
        # driver-following: the signature shows up only where the NVIDIA module is
        # loaded (or only on a driver version none of the clean artifacts run)
        if pm_all_drv and pm_drv:
            if not am_drv:
                hints.append(
                    f"{sig}: appears only in artifacts running the NVIDIA "
                    f"{'/'.join(sorted(pm_drv))} driver and never where it is absent — "
                    f"points at the driver, not the kernel")
            elif not (pm_drv & am_drv):
                hints.append(
                    f"{sig}: appears only on NVIDIA driver {'/'.join(sorted(pm_drv))}, "
                    f"not on {'/'.join(sorted(am_drv))} — points at the driver version")
            continue
        # kernel-following: the driver does not explain it, the kernel set does
        pm_k = {m.kernel_version for m in pm if m.kernel_version}
        am_k = {m.kernel_version for m in am if m.kernel_version}
        if pm_k and am_k and not (pm_k & am_k):
            hints.append(
                f"{sig}: appears only on kernel {'/'.join(sorted(pm_k))} and not "
                f"{'/'.join(sorted(am_k))} — points at the kernel")
    return hints
