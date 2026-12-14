"""Message templates: the high-entropy signature of a kernel log line.

Titles and free text match poorly between a community patch thread and a live
dmesg (`[PATCH 6.12 ...] nvme-tcp: ...` vs `nvme nvme0: I/O 12 QID 3 timeout`).
What *is* stable is the message template: a kernel printk format string with
volatile parts (timestamps, addresses, counters, pids) masked out. Two logs
from different machines of the same failure normalize to the same template, and
so does the quoted snippet a community report carries.

This module is pure and deterministic: no I/O, no model. It is shared by
ingestion (templates stored per record), live recall (templates per block) and
the eval audit.
"""

from __future__ import annotations

import re

# Leading kernel prefixes: "[ 1234.567890] ", plain syslog "kernel:", timestamps.
_PREFIX_RE = re.compile(r"^\s*(?:\[\s*\d+\.\d+\]\s*|(?:kernel|dmesg|kern)\s*:\s*)+")
# Volatile tokens, masked so the format string survives and the values do not.
_SUBS = (
    (re.compile(r"\b[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]\b"), "#pci"),
    (re.compile(r"\b[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]\b"), "#dev"),
    (re.compile(r"\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b"), "#mac"),
    (re.compile(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b"), "#uuid"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "#hex"),
    (re.compile(r"\b\d+(?:\.\d+)?(?:ms|s|us|ns)\b"), "#dur"),
    (re.compile(r"\b\d+\.\d+\b"), "#num"),
    (re.compile(r"\b\d+\b"), "#"),
)
_WS_RE = re.compile(r"\s+")

MAX_TEMPLATE_LEN = 160
# A template must carry some invariant text, not just masked numbers.
_MIN_LETTERS = 6


try:
    from . import _fast as _fast_mod
except Exception:  # extension not built: pure-Python path still works
    _fast_mod = None


def normalize_template(line: str) -> str:
    """Mask volatile parts of one log line; '' when the line is not a message."""
    if _fast_mod is not None and isinstance(line, str):
        fast = _fast_mod.normalize_template(line)
        if fast is not None:
            return fast
    return _normalize_template_py(line)


def _normalize_template_py(line: str) -> str:
    """Mask volatile parts of one log line; '' when the line is not a message."""
    text = (line or "").strip()
    if not text:
        return ""
    text = _PREFIX_RE.sub("", text)
    for pattern, repl in _SUBS:
        text = pattern.sub(repl, text)
    text = _WS_RE.sub(" ", text).strip().casefold()
    if sum(c.isalpha() for c in text) < _MIN_LETTERS:
        return ""
    return text[:MAX_TEMPLATE_LEN]


def templates_from_lines(lines, cap: int = 8) -> list[str]:
    """Distinct message templates in a block, most frequent first."""
    counts: dict[str, int] = {}
    for line in lines or []:
        tpl = normalize_template(str(line))
        if tpl:
            counts[tpl] = counts.get(tpl, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [tpl for tpl, _ in ranked[:max(0, cap)]]


def template_similarity(query: list[str], stored: list[str]) -> tuple[float, bool]:
    """(similarity in [0,1], whether any template matches exactly).

    Exact template equality is the strong signal (the same kernel message
    printed by both machines); the ratio of shared templates is the softer one
    for logs that carry several.
    """
    a, b = {t for t in (query or []) if t}, {t for t in (stored or []) if t}
    if not a or not b:
        return 0.0, False
    shared = a & b
    if not shared:
        return 0.0, False
    return len(shared) / min(len(a), len(b)), True
