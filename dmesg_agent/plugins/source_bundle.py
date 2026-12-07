"""Source plugin: an issue bundle directory (--bundle).

Lets one problem report be analyzed as a unit — the boot log, a failing resume
log, sosreports from several kernel/driver versions, and the reporter's
description — so the analysis can *compare* artifacts instead of reasoning from
a single dmesg. The largest log becomes the main triage input; the others join
the evidence corpus tagged with the kernel/driver/BIOS version found inside each,
and the reporter text becomes untrusted issue context (never evidence).
"""

from __future__ import annotations

import os

from ..collectors.bundle import load_bundle
from . import register


@register("source", order=5,
          description="issue bundle: a directory of logs + reporter docs (--bundle)")
def bundle_source(ctx) -> bool:
    root = getattr(ctx.args, "bundle", None)
    if not root:
        return False
    ctx.log("[1/5]", f"importing issue bundle {root}")
    ib = load_bundle(root, kernel=ctx.args.kernel, distro=ctx.args.distro)
    ctx.bundle = ib.bundle
    ctx.offline_sources = ib.extra_sources
    ctx.bundle_members = ib.members
    if ib.issue_text:
        ctx.issue_text = ib.issue_text
    ctx.log("[1/5]", f"{len(ib.members)} log artifact(s); main="
                     f"{next((m.name for m in ib.members if m.is_main), '?')}; "
                     f"{len(ib.extra_sources)} joined to the corpus")
    for note in ib.skipped[:5]:
        ctx.log("[1/5]", f"bundle skip: {note}")
    return True
