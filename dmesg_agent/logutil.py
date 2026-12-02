"""Standard-library logging setup for diagnostics that must not break the CLI.

User-facing progress stays on stdout/stderr (the CLI's existing UX). Logging is
for best-effort paths — optional metadata, completion generation, network
fallbacks — where an exception is swallowed intentionally and only matters when
someone runs with ``--verbose``.
"""

from __future__ import annotations

import logging
import sys

_FORMAT = "%(levelname)s %(name)s: %(message)s"


def configure_logging(verbose: bool = False) -> None:
    """Route package logging to stderr; DEBUG only for ``-v/--verbose``."""
    level = logging.DEBUG if verbose else logging.WARNING
    root = logging.getLogger()
    if root.handlers:
        root.setLevel(min(root.level or level, level))
        return
    logging.basicConfig(level=level, format=_FORMAT, stream=sys.stderr)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"dmesg_agent.{name}")
