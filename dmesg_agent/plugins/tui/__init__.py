"""Command plugin: a two-pane terminal dashboard for a diagnosis run.

`dmesg-agent tui [diagnose-args…]` spawns the normal CLI as a child process and
renders its run the way a terminal dashboard shows one: a live pipeline
checklist and findings table on the left, context/model/evidence/library
panels on the right, status bar at the bottom. Every argument other than the
display flags below is forwarded verbatim to the child, so the plugin never
re-declares the main CLI's options and gains nothing from them changing.
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import sys

from ...config import load_config
from .. import register
from . import run as run_mod


def _parse(argv: list[str]):
    parser = argparse.ArgumentParser(
        prog="dmesg-agent tui",
        description="run a diagnosis in a child process and render a live "
                    "two-pane dashboard; every other argument is forwarded "
                    "verbatim to dmesg-agent",
    )
    parser.add_argument("--no-live", action="store_true",
                        help="print the final dashboard once instead of redrawing "
                             "the checklist while the child runs")
    parser.add_argument("--width", type=int, default=0, metavar="N",
                        help="dashboard width in columns (default: terminal width)")
    parser.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                        help="colorize severity/health labels (default: auto)")
    return parser.parse_known_args(argv)


def _host() -> str:
    try:
        with open("/etc/machine-id", encoding="utf-8") as f:
            mid = f.read().strip()
        if mid:
            return mid[:12]
    except OSError:
        pass
    return socket.gethostname()


def _meta(extras: list[str]) -> dict:
    """Right-pane metadata: what the forwarded args say plus the saved config."""
    meta = {"source": "", "kernel": "unknown", "distro": "unknown", "host": _host()}
    i = 0
    while i < len(extras):
        tok = extras[i]
        if tok in ("--file", "--ssh", "--bundle") and i + 1 < len(extras):
            meta["source"] = extras[i + 1]
            i += 2
            continue
        if tok in ("--kernel", "--distro") and i + 1 < len(extras):
            meta["kernel" if tok == "--kernel" else "distro"] = extras[i + 1]
            i += 2
            continue
        if not tok.startswith("-") and not meta["source"] and tok != "-":
            meta["source"] = tok
        i += 1
    cfg = load_config()
    meta["model"] = cfg.model or "(auto)"
    meta["base_url"] = cfg.base_url or "(not set)"
    meta["max_tokens"] = cfg.max_tokens
    kwargs = (cfg.extra_body or {}).get("chat_template_kwargs") or {}
    meta["thinking"] = "off" if kwargs.get("enable_thinking") is False else "on"
    return meta


@register("command", order=10,
          description="two-pane terminal dashboard for a run (tui)")
def tui(argv: list[str]) -> int:
    args, extras = _parse(argv)
    color = {"always": True, "never": False,
             "auto": sys.stdout.isatty() and not os.environ.get("NO_COLOR")}[args.color]
    live = bool(not args.no_live and sys.stdout.isatty())
    width = args.width or max(60, shutil.get_terminal_size().columns)
    return run_mod.run(extras, live=live, width=width, color=color,
                       meta=_meta(extras))
