"""Context plugin: recall promoted declarative memory for this diagnosis.

Memory entries come from confirmed outcomes and extracted known issues. They are
prior conclusions, never evidence: the model is told to treat them as leads and
still quote the current host's log verbatim.
"""

from __future__ import annotations

import sys
from pathlib import Path

from ..memory import MemoryError, mark_hits, recall, resolve_db_path
from . import register


@register("context", order=40,
          description="declarative long-term memory recall (prior outcomes, not evidence)")
def memory_context(ctx) -> None:
    if getattr(ctx.args, "no_memory", False):
        ctx.memory_meta = {"status": "disabled"}
        return
    db = resolve_db_path(getattr(ctx.args, "memory_db", None))
    if not Path(db).exists():
        ctx.memory_meta = {"status": "no-store", "store": str(db)}
        return
    spans = [(b.start, b.end, f"L{b.start}-{b.end}") for b in ctx.blocks]
    if not spans:
        spans = [(1, len(ctx.lines), "whole-log")]
    try:
        text, matches = recall(db, ctx.lines, spans)
    except MemoryError as e:
        ctx.memory_meta = {"status": "error", "store": str(db),
                           "error": f"{type(e).__name__}: {e}"}
        print(f"warning: memory recall failed ({e})", file=sys.stderr)
        return
    ctx.memory_meta = {"status": "matched" if matches else "no-match",
                       "store": str(db), "matches": matches}
    if not matches:
        ctx.log("[4/5]", "long-term memory: 0 matches")
        return
    ctx.memory_text = text
    ctx.memory_matches = matches
    mark_hits(Path(db), matches)
    ids = ", ".join(f"#{m['id']}" for m in matches)
    ctx.log("[4/5]", f"long-term memory: {len(matches)} match(es) ({ids})")


@register("post", order=6,
          description="attach the long-term-memory recall trace to the result/report")
def memory_trace(ctx) -> None:
    meta = getattr(ctx, "memory_meta", None)
    if not isinstance(ctx.result, dict) or not meta \
            or meta.get("status") == "disabled":
        return
    ctx.result["memory"] = meta
