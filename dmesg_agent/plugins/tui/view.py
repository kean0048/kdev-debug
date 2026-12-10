"""Pure two-pane dashboard rendering for the `tui` command plugin.

No I/O, no subprocess: every function takes data and returns strings, so the
layout can be asserted at a fixed width in tests. The shape mirrors the
two-pane terminal dashboard the plugin imitates — left: live pipeline
checklist, findings table, summary line; right: context / model / evidence /
collections / library / score panels; bottom: status bar. Coloring reuses
`report.apply_ansi` so severity and health labels match the Markdown report.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ...report import apply_ansi, build_verdict
from ...verify import VerifySummary

# Stage keys are bounded by the stage labels the CLI and plugins print
# ([1/5]..[5/5] plus [3.5]), so the live checklist has a fixed height and can
# be redrawn in place without scrollback math or an alternate screen.
STAGE_KEYS = ("1/5", "2/5", "3/5", "3.5", "4/5", "5/5")
STAGE_TITLES = {"1/5": "source", "2/5": "triage", "3/5": "collect",
                "3.5": "context", "4/5": "analyze", "5/5": "deep + verify"}
STAGE_RE = re.compile(r"^\[(\d(?:\.\d)?/5)\]\s*(.*)$")
# passwds._terminal prompts the user on the tty; when it falls back to the
# child's stderr we echo the prompt so the user can still answer it
PROMPT_RE = re.compile(r"^\[dmesg-agent\] .*\(Enter to skip\):\s*$")
_SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
_SCORECARDS = Path(__file__).resolve().parents[2] / "scorecards"


def clip(text: str, width: int) -> str:
    text = str(text)
    return text if len(text) <= width else text[:width - 1] + "…"


def wrap(text: str, width: int) -> list[str]:
    words, lines, cur = str(text).split(), [], ""
    for word in words:
        if len(cur) + len(word) + (1 if cur else 0) > width and cur:
            lines.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}" if cur else word
    return lines or [""]


def bar(frac: float, width: int) -> str:
    filled = max(0, min(width, round(max(0.0, min(1.0, frac)) * width)))
    return "█" * filled + "░" * (width - filled)


def pane_split(width: int) -> tuple[int, int]:
    """Side-by-side panes need room for both columns; below 100 stack them."""
    return (62, 38) if width >= 100 else (width, width)


def feed_stage(stages: dict, line: str) -> bool:
    """Record one stderr line in the stage table; True if it was a stage line."""
    m = STAGE_RE.match(line.strip())
    if not m or m.group(1) not in STAGE_KEYS:
        return False
    stages[m.group(1)] = m.group(2).strip() or STAGE_TITLES[m.group(1)]
    return True


def quote_stats(result: dict | None) -> tuple[int, int, int]:
    """(total, passed, line_mismatch) over every quote in the result."""
    total = passed = mismatch = 0
    for tier in ("findings", "inconclusive_concerns"):
        for item in (result or {}).get(tier) or []:
            if not isinstance(item, dict):
                continue
            for ev in item.get("evidence") or []:
                if isinstance(ev, dict) and "verified" in ev:
                    total += 1
                    passed += 1 if ev.get("verified") else 0
                    mismatch += 1 if ev.get("actual_line") else 0
    for d in (result or {}).get("dismissed_concerns") or []:
        if isinstance(d, dict) and "quote_verified" in d:
            total += 1
            passed += 1 if d.get("quote_verified") else 0
    return total, passed, mismatch


def fmt_elapsed(seconds: float) -> str:
    s = max(0, int(seconds))
    return f"{s // 60}m {s % 60}s" if s >= 60 else f"{s}s"


def render_checklist(stages: dict, width: int, color: bool) -> list[str]:
    seen = [k for k in STAGE_KEYS if k in stages]
    active = seen[-1] if seen else None
    lines = []
    for key in STAGE_KEYS:
        if key in stages:
            mark = "▶" if key == active else "✓"
            msg = stages[key]
        else:
            mark, msg = "·", STAGE_TITLES[key]
        lines.append(clip(f"{mark} [{key}] {msg}", width))
    return lines


def render_findings_table(result: dict | None, width: int, color: bool) -> list[str]:
    head = f"{'#':>2}  {'severity':<10} {'subsystem':<10} {'issue':<24} evidence"
    rows = [clip(head, width), clip(f"{'--':>2}  {'-' * 10} {'-' * 10} {'-' * 24} --------", width)]
    n = 0
    for tier, mark in (("findings", "✓"), ("inconclusive_concerns", "?")):
        for item in (result or {}).get(tier) or []:
            if not isinstance(item, dict):
                continue
            n += 1
            sev = str(item.get("severity") or item.get("estimated_severity") or "?")
            label = f"{_SEV_ICON.get(sev, '')} {sev}".strip()
            evs = [e for e in item.get("evidence") or [] if isinstance(e, dict)]
            ok = sum(1 for e in evs if e.get("verified"))
            case = item.get("case")
            cid = case.get("case_id") if isinstance(case, dict) else None
            rows.append(clip(
                f"{mark}{n:>2}  {label:<10} {str(item.get('subsystem') or '?'):<10} "
                f"{str(item.get('title') or ''):<24} {ok}/{len(evs)}"
                + (f"  case #{cid}" if cid is not None else ""), width))
    if n == 0:
        rows.append(clip("     (no findings in this run)", width))
    return rows


def render_summary_line(result: dict | None, elapsed: float, width: int,
                        color: bool) -> str:
    total, passed, _mismatch = quote_stats(result)
    verdict = build_verdict(result, VerifySummary(total=total, passed=passed))
    deep = sum(1 for f in (result or {}).get("findings") or []
               if isinstance(f, dict) and f.get("deep_confirmed"))
    parts = [f"HEALTH: {verdict['health']}", verdict["headline"],
             f"evidence {passed}/{total} verified" if total else "no evidence quotes"]
    if deep:
        parts.append(f"deep-verified {deep}")
    parts.append(fmt_elapsed(elapsed))
    return clip(" · ".join(parts), width)


def _section(title: str, rows: list[str], width: int) -> list[str]:
    return [clip(title, width)] + [clip(r, width) for r in rows]


def render_context_pane(meta: dict, width: int) -> list[str]:
    return _section("Context", [
        f"  source    {meta.get('source') or '?'}",
        f"  kernel    {meta.get('kernel') or '?'}",
        f"  distro    {meta.get('distro') or '?'}",
        f"  host      {meta.get('host') or '?'}",
    ], width)


def render_model_pane(meta: dict, width: int) -> list[str]:
    return _section("Model", [
        f"  model     {meta.get('model') or '?'}",
        f"  endpoint  {meta.get('base_url') or '(not set)'}",
        f"  ceiling   {meta.get('max_tokens') or '?'} tokens",
        f"  thinking  {meta.get('thinking') or '?'}",
    ], width)


def render_evidence_pane(result: dict | None, width: int) -> list[str]:
    total, passed, mismatch = quote_stats(result)
    frac = passed / total if total else 0.0
    ver = (result or {}).get("verification") or {}
    rows = [f"  {bar(frac, 24)} {passed}/{total} verbatim"]
    rows.append(f"  line drift   {mismatch}")
    rows.append(f"  demoted      {ver.get('demoted_findings', 0)}")
    rows.append(f"  reverted     {ver.get('reverted_dismissals', 0)}")
    return _section("Evidence", rows, width)


def render_collections_pane(result: dict | None, width: int) -> list[str]:
    facts = [f for f in (result or {}).get("facts") or [] if isinstance(f, dict)]
    deep = sum(1 for f in (result or {}).get("findings") or []
               if isinstance(f, dict) and f.get("deep_confirmed"))
    return _section("Collections", [
        f"  facts      {len(facts)}",
        f"  deep-verified {deep}",
        f"  open questions {len([c for c in (result or {}).get('inconclusive_concerns') or [] if isinstance(c, dict)])}",
    ], width)


def _count(value) -> int:
    """The result JSON stores some counters as ints and some as lists."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, list):
        return len(value)
    return 0


def render_library_pane(result: dict | None, width: int) -> list[str]:
    kb = (result or {}).get("knowledge") or {}
    ki = (result or {}).get("known_issues") or {}
    mem = (result or {}).get("memory") or {}
    usage = [u for u in ki.get("usage") or [] if isinstance(u, dict)]
    applied = sum(1 for u in usage if str(u.get("used", "")).lower() == "applied")
    return _section("Library", [
        f"  cases      {_count(kb.get('new_cases'))} new, "
        f"{_count(kb.get('recurrences'))} recurring",
        f"  known issues {ki.get('status', '?')} · {len(usage)} reported, "
        f"{applied} applied",
        f"  memory     {mem.get('status', '?')}",
    ], width)


def committed_score() -> str:
    """The latest committed weekly scorecard, as a one-line footer."""
    cards = sorted(_SCORECARDS.glob("20??-W??.json"))
    if not cards:
        return ""
    try:
        data = json.loads(cards[-1].read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict) or data.get("overall") is None:
        return ""
    return f"score {data.get('week', '?')}: {data['overall']}/10 ({data.get('grade', '?')})"


def render_score_pane(width: int) -> list[str]:
    score = committed_score()
    return _section("Score", [f"  {score}"] if score else ["  no committed scorecard"],
                    width)


def render_status_bar(meta: dict, exit_code: int, width: int, color: bool) -> str:
    return clip(f" dmesg-agent tui · {meta.get('source') or '?'} · "
                f"{meta.get('model') or '?'} · exit {exit_code} ", width)


def render_view(result: dict | None, meta: dict, stages: dict, elapsed: float,
                width: int, color: bool, error_note: str = "",
                exit_code: int = 0) -> str:
    lw, rw = pane_split(width)
    left = (render_checklist(stages, lw, color) + [""]
            + render_findings_table(result, lw, color))
    right = (render_context_pane(meta, rw) + [""] + render_model_pane(meta, rw) + [""]
             + render_evidence_pane(result, rw) + [""] + render_collections_pane(result, rw)
             + [""] + render_library_pane(result, rw) + [""] + render_score_pane(rw))
    if width >= 100:
        height = max(len(left), len(right))
        left += [""] * (height - len(left))
        right += [""] * (height - len(right))
        body = [f"{ll:<{lw}}  {rr:<{rw}}" for ll, rr in zip(left, right, strict=True)]
    else:
        body = left + [""] + right
    lines = body + ["", render_summary_line(result, elapsed, width, color)]
    if error_note:
        lines.append(clip(f"! {error_note}", width))
    lines += ["-" * width, render_status_bar(meta, exit_code, width, color)]
    frame = "\n".join(lines)
    return apply_ansi(frame) if color else frame
