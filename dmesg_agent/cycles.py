"""Deterministic suspend/resume cycle pairing: which cycles faulted, which stayed clean.

Intermittent resume bugs are decided by exactly one comparison: the error lines
inside a failing resume window versus the clean windows around it. This module
slices a log into PM suspend/resume cycles, runs the triage signatures over
each window, and reports the pairing as a table — no model, and a "clean" row
is a mechanically checkable negative-evidence statement ("cycle N: zero
error-signature lines between suspend entry and the resume tail").

This is the shape of evidence an analyst reaches for on
"corruption only after some resumes" bugs; making it deterministic means the
model cannot hallucinate a clean cycle — it can only cite the table.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .triage import match_names

_ENTRY = re.compile(r"PM:\s*(?:suspend|hibernation) entry", re.IGNORECASE)
_EXIT = re.compile(r"PM:\s*(?:suspend|hibernation) exit", re.IGNORECASE)
_MONO = re.compile(r"^\[\s*(\d+\.\d+)\]")
_JOURNAL_TS = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

# faults surface shortly after "PM: suspend exit"; bound how far a cycle's tail
# reaches so a clean boot-to-shutdown stretch is not credited to it
EXIT_TAIL_LINES = 300


@dataclass
class Cycle:
    index: int                # 1-based
    entry_line: int           # 1-based, inclusive
    exit_line: int | None     # None when the log ends before a resume completed
    window_end: int           # 1-based, inclusive
    mono_start: float | None
    mono_end: float | None
    state: str                # clean | faulty | incomplete
    hits: dict[str, int] = field(default_factory=dict)
    samples: list[tuple[int, str]] = field(default_factory=list)

    @property
    def duration_s(self) -> float | None:
        if self.mono_start is None or self.mono_end is None:
            return None
        return round(self.mono_end - self.mono_start, 3)


def _mono(line: str) -> float | None:
    m = _MONO.match(line)
    if m:
        return float(m.group(1))
    return None


def pair_cycles(lines: list[str]) -> list[Cycle]:
    """Slice suspend/resume cycles and count signature hits in each window."""
    entries = [i + 1 for i, ln in enumerate(lines) if _ENTRY.search(ln)]
    exits = [i + 1 for i, ln in enumerate(lines) if _EXIT.search(ln)]
    cycles: list[Cycle] = []
    for n, entry in enumerate(entries):
        next_entry = entries[n + 1] if n + 1 < len(entries) else len(lines) + 1
        # the resume must belong to THIS cycle: an exit that only appears after
        # the next suspend entry means this cycle never completed, and crediting
        # it with the next cycle's exit would turn an unfinished resume into a
        # "clean" row the model is told to cite as verifiable absence
        exit_line = next((e for e in exits if entry <= e < next_entry), None)
        if exit_line is None:
            state = "incomplete"
            window_end = min(next_entry - 1, len(lines))
            mono_end = None
        else:
            # the tail runs to the next suspend, bounded so an idle stretch
            # after a clean resume is not counted into this cycle
            window_end = min(exit_line + EXIT_TAIL_LINES, next_entry - 1, len(lines))
            mono_end = _mono(lines[window_end - 1])
            state = "clean"
        hits: dict[str, int] = {}
        samples: list[tuple[int, str]] = []
        for i in range(entry, window_end + 1):
            if i == entry or i == exit_line:
                continue  # the PM markers themselves are not faults
            line = lines[i - 1]
            names = match_names(line)
            if not names:
                continue
            state = "faulty" if exit_line is not None else state
            for name in names:
                hits[name] = hits.get(name, 0) + 1
            if len(samples) < 3:
                samples.append((i, line.strip()[:160]))
        cycles.append(Cycle(index=n + 1, entry_line=entry, exit_line=exit_line,
                            window_end=window_end, mono_start=_mono(lines[entry - 1]),
                            mono_end=mono_end, state=state, hits=hits, samples=samples))
    return cycles


def _fmt_ts(lines: list[str], lineno: int) -> str:
    line = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
    m = _MONO.match(line)
    if m:
        return f"{float(m.group(1)):.1f}s"
    m = _JOURNAL_TS.match(line)
    if m:
        return m.group(1)
    return f"L{lineno}"


def render_cycles(cycles: list[Cycle], lines: list[str] | None = None,
                  max_chars: int = 4_000) -> str:
    """Render the pairing table plus the machine-checkable negative-evidence notes."""
    if not cycles:
        return ""
    lines = lines or []
    out: list[str] = [
        "## Suspend/resume cycle pairing (rule-extracted; not model output)",
        "",
        "| cycle | state | window (lines) | duration | signature hits |",
        "|---|---|---|---|---|",
    ]
    for c in cycles:
        hits = ", ".join(f"{name} x{count}" for name, count in sorted(c.hits.items())) or "none"
        window = (f"{_fmt_ts(lines, c.entry_line)} → {_fmt_ts(lines, c.window_end)}"
                  if lines else f"L{c.entry_line}-L{c.window_end}")
        dur = f"{c.duration_s}s" if c.duration_s is not None else "?"
        out.append(f"| {c.index} | {c.state} | {window} | {dur} | {hits} |")
    out.append("")
    for c in cycles:
        if c.state == "clean" and c.exit_line:
            out.append(f"- Cycle {c.index}: **zero** error-signature lines between suspend entry "
                       f"(L{c.entry_line}) and the resume tail (L{c.window_end}) — this clean "
                       f"comparison is verifiable absence, cite it as such.")
        elif c.state == "incomplete":
            out.append(f"- Cycle {c.index}: suspend entry at L{c.entry_line} but no "
                       f"'suspend exit' in the log — the resume never completed in this capture.")
        elif c.samples:
            out.append(f"- Cycle {c.index} (faulty): first signals " +
                        "; ".join(f"L{n}: {txt[:90]}" for n, txt in c.samples))
    text = "\n".join(out)
    if len(text) > max_chars:
        text = text[:max_chars].rsplit("\n", 1)[0] + "\n... (cycles truncated) ..."
    return text
