"""Collect plugin: call-trace → kernel source correlation, and log-message →
source print site (where the line is printed, when it was introduced, whether
a fix is already in the running kernel)."""

from __future__ import annotations

import os
import sys

from ..srcmap import SrcMap, extract_symbols
from ..templates import templates_from_lines
from . import register


@register("collect", order=50,
          description="call-trace source correlation + message print sites and "
                      "known-fix candidates (--kernel-src)")
def srcmap(ctx) -> None:
    src_path = ctx.args.kernel_src or os.environ.get("DMESG_AGENT_KERNEL_SRC")
    if not src_path or ctx.args.no_srcmap:
        return
    sm = SrcMap(src_path)
    if not sm.available:
        print(f"warning: kernel source tree unavailable ({src_path}); "
              f"skipping source correlation", file=sys.stderr)
        return
    ctx.srcmap_version = sm.version
    running = getattr(ctx.bundle, "kernel_version", "") if ctx.bundle else ""

    syms = extract_symbols(ctx.lines)
    if syms:
        ctx.log("[3.5]", f"source correlation: {len(syms)} trace functions @ {src_path}")
        try:
            sm.build_index(progress=lambda m: print(f"  {m}", file=sys.stderr))
            ctx.source_text, matched = sm.render(syms, running_kernel=running)
            ctx.log("[3.5]", f"correlated {len(matched)}/{len(syms)} functions")
        except Exception as e:
            print(f"warning: source correlation failed ({e}); continuing without sources",
                  file=sys.stderr)

    # Message origin: the stable templates of the fault-bearing lines are
    # looked up in the source tree. This is what answers "where does this
    # line come from and is it already fixed in my kernel", deterministically.
    fault_lines = [line for line in ctx.lines
                   if "error" in line.lower() or "fail" in line.lower()
                   or "timeout" in line.lower() or "warn" in line.lower()
                   or "bug" in line.lower()]
    templates = templates_from_lines(fault_lines or ctx.lines, cap=6)
    if templates:
        try:
            hits = sm.find_message(templates, running_kernel=running)
            if hits:
                text = sm.render_messages(hits, running_kernel=running)
                ctx.source_text = (ctx.source_text + "\n\n" + text).strip() \
                    if ctx.source_text else text
                ctx.log("[3.5]", f"message origin: {len(hits)}/{len(templates)} "
                                 f"template(s) located in the source tree")
        except Exception as e:
            print(f"warning: message-origin lookup failed ({e}); continuing",
                  file=sys.stderr)
