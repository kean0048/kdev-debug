"""Collect plugin: rule-extracted suspend/resume cycle pairing from the log.

Works offline (on the loaded log only, no executor needed). The table joins
the prompt as scan context and the report appendix, giving the model a
mechanically checkable clean/faulty comparison for intermittent resume bugs.
"""

from __future__ import annotations

from ..cycles import pair_cycles, render_cycles
from . import register


@register("collect", order=14,
          description="suspend/resume cycle pairing table (deterministic, model-free)")
def cycles(ctx) -> None:
    if len(ctx.lines) < 2:
        return
    found = pair_cycles(ctx.lines)
    if not found:
        return
    text = render_cycles(found, ctx.lines)
    if not text:
        return
    ctx.scan_text = (ctx.scan_text + "\n\n" + text).strip() if ctx.scan_text else text
    faulty = sum(1 for c in found if c.state == "faulty")
    incomplete = sum(1 for c in found if c.state == "incomplete")
    ctx.log("[3/5]", f"cycle pairing: {len(found)} suspend/resume cycle(s) — "
                     f"{faulty} faulty, {incomplete} incomplete")
