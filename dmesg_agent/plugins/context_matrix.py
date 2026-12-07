"""Context plugin: cross-version signature matrix for an issue bundle.

With two or more bundle artifacts (different kernel/driver/BIOS versions), run
the triage signatures over each and inject the grid plus version-aligned
attribution hints as non-evidence lead context. On a single log this is inert.
"""

from __future__ import annotations

from ..matrix import attribution_hints, build_matrix, render_matrix
from . import register


@register("context", order=50,
          description="cross-version signature matrix for a multi-artifact bundle")
def matrix(ctx) -> None:
    members = list(ctx.bundle_members or [])
    if len(members) < 2:
        return
    grid = build_matrix(members)
    if not grid:
        return
    text = render_matrix(grid, members)
    hints = attribution_hints(grid, members)
    if hints:
        text += "\n\n### Attribution leads (deterministic, interpret before use)\n" + \
                "\n".join(f"- {h}" for h in hints)
    if text:
        ctx.matrix_text = text
        ctx.log("[3/5]", f"cross-version matrix: {len(grid)} signature(s) across "
                         f"{len(members)} artifact(s)")
