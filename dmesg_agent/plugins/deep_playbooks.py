"""Deep plugin: per-concern whitelisted collection and verdict (multi-round)."""

from __future__ import annotations

from ..analyze import deep_dive, plan_deep_checks
from . import register


@register("deep", order=10,
          description="per-concern playbook collection → verdict, with follow-up rounds")
def deep(ctx) -> None:
    if ctx.result is None or not ctx.result.get("inconclusive_concerns"):
        return
    # a confirmed case from the library is context, not proof: it never replaces
    # deep verification, or a wrong past conclusion would silently suppress the
    # collection that could contradict it
    if ctx.args.no_deep or ctx.executor is None:
        return
    n = len(ctx.result["inconclusive_concerns"])
    ctx.log("[5/5]", f"deep-verifying {min(n, ctx.args.max_verify)}/{n} open questions "
                     "(a password prompt may appear for root-level collection)")
    quiet = getattr(ctx.args, "quiet", False)

    def planner(concern, exclude, gap):
        return plan_deep_checks(ctx.client, concern, exclude, gap, quiet=quiet)

    ctx.result, ctx.corpus = deep_dive(
        ctx.client, ctx.executor, ctx.result, ctx.lines, ctx.bundle,
        max_concerns=ctx.args.max_verify, extra_corpus=ctx.scan_lines,
        make_stream=ctx.make_stream, max_rounds=ctx.args.deep_rounds,
        quiet=quiet, planner=planner)
    ctx.deep_used = True
    dd = ctx.result.get("deep_dive_summary") or {}
    ctx.log("[5/5]", f"deep verification: confirmed {dd.get('confirmed', 0)}, "
                     f"dismissed {dd.get('dismissed', 0)}, still open "
                     f"{dd.get('inconclusive', 0)}, failed {dd.get('skipped', 0)}")
