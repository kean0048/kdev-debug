"""Markdown report renderer: verdict-first, three-tier routing, deep evidence."""

from __future__ import annotations

import re

from . import __version__
from .collectors.base import RawBundle
from .collectors.bundle import render_bundle_provenance
from .logutil import get_logger
from .triage import Block
from .verify import VerifySummary

log = get_logger("report")
SEVERITY = {"critical": "🔴 critical", "high": "🟠 high", "medium": "🟡 medium", "low": "⚪ low"}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_BOX_WIDTH = 76


def _esc(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _short(text, limit: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _evidence_table(evidences) -> list[str]:
    lines = ["", "| Verified | Line | Log excerpt | Why it is evidence |", "|---|---|---|---|"]
    for ev in evidences:
        if not isinstance(ev, dict):
            continue
        mark = "✅" if ev.get("verified") else "⚠"
        line = str(ev.get("line", ev.get("source", "?")))
        if ev.get("actual_line") and str(ev.get("actual_line")) != line:
            line += f" (actually {ev['actual_line']})"
        lines.append(f"| {mark} | {line} | {_esc(ev.get('quote', ''))} | {_esc(ev.get('why', ''))} |")
    return lines


# --------------------------------------------------------------- verdict

def _finding_sev(f: dict) -> str:
    return str(f.get("severity", "")).lower()


def collect_actions(result: dict, limit: int = 4) -> list[str]:
    """Aggregate next_steps from the most severe findings, de-duplicated."""
    actions: list[str] = []
    seen: set[str] = set()
    findings = [f for f in (result.get("findings") or []) if isinstance(f, dict)]
    findings.sort(key=lambda f: SEV_RANK.get(_finding_sev(f), 9))
    for finding in findings:
        for step in finding.get("next_steps") or []:
            text = " ".join(str(step).split())
            key = text.casefold()
            if text and key not in seen:
                seen.add(key)
                actions.append(text)
                if len(actions) >= limit:
                    return actions
    if not actions:
        for concern in (result.get("inconclusive_concerns") or [])[:limit]:
            if isinstance(concern, dict) and concern.get("verification_question"):
                text = "Verify: " + " ".join(str(concern["verification_question"]).split())
                if text.casefold() not in seen:
                    seen.add(text.casefold())
                    actions.append(text)
                    if len(actions) >= limit:
                        break
    return actions


def unverified_notice(result: dict | None) -> list[str]:
    """Lines warning that the model output was not fully backed by evidence."""
    if not isinstance(result, dict):
        return []
    ver = result.get("verification") or {}
    errors = result.get("validation_errors") or []
    lines = []
    if ver.get("demoted_findings"):
        lines.append(f"**{ver['demoted_findings']} finding(s) were demoted to open questions: "
                     "none of their evidence could be verified against the data.**")
    if ver.get("reverted_dismissals"):
        lines.append(f"**{ver['reverted_dismissals']} dismissal(s) were reverted: they had no "
                     "verifiable counter-evidence quote.**")
    if ver.get("unverified_commits"):
        lines.append(f"**{ver['unverified_commits']} commit hash(es) in the conclusions could "
                     "not be traced to the log or the supplied context — treat those fix "
                     "pointers as unverified.**")
    if errors:
        lines.append(f"**The model broke the evidence contract {len(errors)} time(s) even after "
                     "the retry; treat every conclusion below as unverified.**")
        lines.extend(f"  - {_esc(e)}" for e in errors[:5])
    return lines


def build_verdict(result: dict | None, summary: VerifySummary) -> dict:
    """Result-first headline data shared by the Markdown box, brief and HTML."""
    if result is None:
        return {"health": "NO DATA", "headline": "the model returned no parseable result",
                "top": [], "actions": [], "chips": ["see raw output"]}
    findings = [f for f in (result.get("findings") or []) if isinstance(f, dict)]
    sevs = [_finding_sev(f) for f in findings]
    tainted = bool(unverified_notice(result))
    if "critical" in sevs:
        health = "CRITICAL"
    elif "high" in sevs:
        health = "WARNING"
    elif sevs:
        health = "ATTENTION"
    elif result.get("inconclusive_concerns"):
        health = "UNKNOWN"
    else:
        health = "OK"
    if tainted:
        # an unverified run must never read as a clean bill of health
        health = "UNVERIFIED"

    risk_text = " ".join(
        " ".join(str(f.get(k, "")) for k in ("title", "severity_explanation",
                                             "root_cause_hypothesis", "causal_chain"))
        for f in findings).lower()
    data_risk = any(phrase in risk_text for phrase in
                    ("data loss", "data-loss", "data corruption", "data corruption risk"))
    if findings:
        headline = f"{len(findings)} confirmed issue(s)" + (", data-loss risk" if data_risk else "")
    else:
        headline = ("no confirmed issues, open questions remain"
                    if result.get("inconclusive_concerns") else "no problems detected")
        if data_risk:
            headline += ", data-loss risk"

    top = []
    for f in sorted(findings, key=lambda x: SEV_RANK.get(_finding_sev(x), 9))[:3]:
        top.append({"severity": _finding_sev(f) or "?",
                    "title": _short(f.get("title", "Untitled issue"), 64),
                    "subsystem": _short(f.get("subsystem", "?"), 24)})

    chips = []
    chips.append(f"evidence {summary.rate} verified" if summary.total else "no evidence quotes")
    if tainted:
        chips.append("⚠ unverified output")
    deep = sum(1 for f in findings if f.get("deep_confirmed"))
    if deep:
        chips.append(f"deep-verified {deep}")
    kb = result.get("knowledge") or {}
    fast = kb.get("fast_path_cases") or ([kb["fast_path"]] if kb.get("fast_path") else [])
    if fast:
        ids = ", ".join(f"#{c.get('case_id')}" for c in fast
                        if isinstance(c, dict) and c.get("case_id") is not None)
        chips.append(f"fast path · {ids}" if ids else "fast path")
    if kb.get("recurrences"):
        chips.append(f"recurring {kb['recurrences']}")
    diff = kb.get("diff")
    if isinstance(diff, dict):
        chips.append(f"since last run +{len(diff.get('new') or [])} / "
                     f"-{len(diff.get('resolved') or [])}")
    return {"health": health, "headline": headline, "top": top,
            "actions": collect_actions(result), "chips": chips}


def render_verdict_box(verdict: dict) -> str:
    lines = [f"HEALTH: {verdict['health']} — {verdict['headline']}"]
    for i, item in enumerate(verdict["top"], 1):
        lines.append(f"{i}. [{item['severity']}] {item['title']} ({item['subsystem']})")
    if verdict["actions"]:
        lines.append("DO NOW")
        for i, action in enumerate(verdict["actions"], 1):
            lines.append(f"  {i}. {_short(action, _BOX_WIDTH - 6)}")
    if verdict["chips"]:
        lines.append(" | ".join(verdict["chips"]))
    width = min(_BOX_WIDTH, max(len(line) for line in lines) + 2)
    top = "+" + "-" * width + "+"
    body = [top]
    for line in lines:
        body.append("| " + line.ljust(width - 2) + " |")
    body.append(top)
    return "\n".join(body)


def _footer() -> str:
    line = f"Generated by dmesg-agent v{__version__}"
    try:
        from .scorecard import latest_score
        card = latest_score()
        if card:
            line += (f" · software score {card.get('overall')}/10 "
                     f"({card.get('week')}, started {card.get('scoring_start', '?')})")
    except Exception as e:  # scorecard is optional metadata; never break the report
        log.debug("scorecard footer unavailable: %s", e)
    return line


# --------------------------------------------------------------- render

def render(result: dict | None, bundle: RawBundle, summary: VerifySummary,
           blocks: list[Block], raw_text: str = "", prefetch_used: bool = False,
           deep_used: bool = False, source_text: str = "", srcmap_version: str = "",
           scan_used: bool = False, scan_text: str = "",
           changes_text: str = "", matrix_text: str = "",
           prefetch_text: str = "", show_context: bool = True) -> str:
    verdict = build_verdict(result, summary)
    out: list[str] = ["# dmesg AI diagnosis report", "", "```text",
                      render_verdict_box(verdict), "```", ""]
    out.append(f"- Source: `{bundle.source}`  Kernel: {bundle.kernel_version}  Distro: {bundle.distro}")
    out.append(f"- Pipeline: prefilter {len(blocks)} segments"
               f"{' → proactive system scan' if scan_used else ''}"
               f"{' → system-change correlation' if changes_text else ''}"
               f"{' → prefetched context' if prefetch_used else ''}"
               f" → LLM three-tier analysis{' → deep verification' if deep_used else ''}"
               f" → evidence check")
    rate = summary.rate if summary.total else "no evidence quoted"
    out.append(f"- **Evidence verification: {rate} quotes passed verbatim matching**" +
               (f" ({summary.line_mismatch} with an off-by-N line number; content confirmed)"
                if summary.line_mismatch else ""))
    out.append("")

    notice = unverified_notice(result)
    if notice:
        out.append("> ⚠ " + notice[0])
        out.extend(f"> {line}" for line in notice[1:])
        out.append("")

    if result is not None and result.get("_repaired_truncation"):
        out.append("> ⚠ The model output was truncated and the JSON was auto-repaired; "
                   "the last conclusion may be incomplete.")
        out.append("")

    if result is None:
        out.append("> ⚠ The model did not return conforming JSON. Raw output below — read it manually:\n")
        out.append("```text")
        out.append(raw_text.strip() or "(empty)")
        out.append("```")
        out.append("")
        out.append("---")
        out.append(_footer())
        return "\n".join(out)

    out.append("## Overall conclusion\n")
    out.append(str(result.get("summary", "(none)")))
    out.append("")

    dd = result.get("deep_dive_summary")
    if dd:
        out.append(f"- Deep verification: {dd.get('attempted', 0)} attempted in "
                   f"{dd.get('rounds', 0)} collection round(s) → "
                   f"confirmed {dd.get('confirmed', 0)}, dismissed {dd.get('dismissed', 0)},"
                   f" still inconclusive {dd.get('inconclusive', 0)}"
                   + (f", failed {dd.get('skipped', 0)}" if dd.get("skipped") else ""))
        out.append("")

    kb = result.get("knowledge")
    if isinstance(kb, dict) and kb.get("matches"):
        out.append("## Case library (shadow mode)\n")
        out.append(f"> {len(kb['matches'])} finding(s) fingerprinted into the per-host case "
                   f"library (host `{kb.get('host', '?')}`, {kb.get('new_cases', 0)} new "
                   f"case(s), {kb.get('recurrences', 0)} recurrence(s)). Shadow mode records "
                   "matches without changing the analysis; confirm a case with "
                   "`dmesg-agent cases confirm <id>` to prepare the future fast path.")
        out.append("")
        diff = kb.get("diff")
        if isinstance(diff, dict):
            new = ", ".join(t.get("title", "") for t in diff.get("new") or []) or "none"
            resolved = ", ".join(t.get("title", "") for t in diff.get("resolved") or []) or "none"
            out.append(f"- Since the previous run: **{len(diff.get('new') or [])} new** "
                       f"({_esc(new)}), **{len(diff.get('resolved') or [])} resolved** "
                       f"({_esc(resolved)}), {len(diff.get('ongoing') or [])} ongoing.")
            out.append("")
        out.append("| Finding | Case | Match | Status | Seen | First seen |")
        out.append("|---|---|---|---|---|---|")
        for m in kb["matches"]:
            idx = m.get("finding_index")
            label = f"#{idx + 1}" if isinstance(idx, int) else "?"
            tier = str(m.get("tier", "?"))
            if tier == "fuzzy" and m.get("similar_case_id"):
                tier = f"similar to #{m['similar_case_id']} ({m.get('score', '?')})"
            out.append(f"| {label} {_esc(m.get('title', ''))} | #{m.get('case_id', '?')} "
                       f"| {tier} | {m.get('status', '?')} | {m.get('occurrences', '?')} "
                       f"| {m.get('first_seen', '?')} |")
        out.append("")

    findings = result.get("findings", [])
    if findings:
        out.append("## Confirmed issues\n")
        for i, f in enumerate(findings, 1):
            if not isinstance(f, dict):
                continue
            sev_key = str(f.get("severity", "")).lower()
            sev = SEVERITY.get(sev_key, str(f.get("severity", "?")))
            tag = " 🔍 confirmed by deep verification" if f.get("deep_confirmed") else ""
            out.append(f"### {i}. {sev} | {f.get('title', 'Untitled issue')}{tag}")
            out.append(f"- **Level:** {sev}")
            out.append(f"- Subsystem: {f.get('subsystem', '?')}")
            if f.get("evidence_verified") is False:
                out.append("- ⚠ **None of the evidence could be verified against the original log — treat this conclusion with suspicion**")
            rec = f.get("recurrence")
            if rec:
                out.append(f"- 🔁 Recurrence: seen {rec.get('count', 1)} times on this host "
                           f"(first seen {rec.get('first_seen', '?')})")
            case = f.get("case")
            if isinstance(case, dict):
                extras = []
                if case.get("similar_case_id"):
                    extras.append(f"similar to case #{case['similar_case_id']}")
                if case.get("regression"):
                    extras.append("⚠ regression after being marked fixed")
                suffix = f" — {', '.join(extras)}" if extras else ""
                out.append(f"- 🗂 Case #{case.get('id', '?')} ({case.get('tier', '?')} match, "
                           f"status {case.get('status', '?')}, "
                           f"{case.get('occurrences', '?')} occurrence(s){suffix})")
            evs = [e for e in (f.get("evidence") or []) if isinstance(e, dict)]
            ok = sum(1 for e in evs if e.get("verified"))
            # 1) how it was found / proof: verified log evidence
            out.append(f"- **How it was found — evidence basis ({ok}/{len(evs)} verbatim quote(s) verified):**")
            out.extend(_evidence_table(evs))
            # 2) analysis: how the conclusion was derived
            out.append("- **Analysis (how this conclusion was derived):**")
            out.append(f"- Root-cause hypothesis: {f.get('root_cause_hypothesis', '(none)')}")
            if f.get("attribution"):
                out.append(f"- 🧭 Component attribution: {f['attribution']}")
            if f.get("causal_chain"):
                out.append(f"- Causal chain: {f['causal_chain']}")
            # 3) conclusion: level + impact judgment + actions
            impact = f.get("severity_explanation") or ""
            conclusion = f"**Conclusion ({sev}):** {f.get('title', '')}"
            if impact:
                conclusion += f" — {impact}"
            out.append(f"- {conclusion}")
            steps = f.get("next_steps") or []
            if steps:
                out.append("- How to fix / next actions:")
                for s in steps:
                    out.append(f"  - {s}")
            # 4) additional evidence collected specifically for this issue
            dd = f.get("deep_dive") or {}
            collected = dd.get("collected") or []
            if collected:
                out.extend(_collected_block(collected, "this issue",
                                            notes=dd.get("command_notes")))
            out.append("")
    else:
        out.append("## No confirmed issues\n")

    inconclusives = [c for c in (result.get("inconclusive_concerns") or []) if isinstance(c, dict)]
    if inconclusives:
        out.append("## Open suspicious signals\n")
        for i, c in enumerate(inconclusives, 1):
            est = SEVERITY.get(str(c.get("estimated_severity", "")).lower(), str(c.get("estimated_severity", "?")))
            out.append(f"### {i}. {est}? | {c.get('title', '')}")
            out.append(f"- **Level (if confirmed):** {est}")
            if c.get("unverified"):
                out.append(f"- ⚠ **Not a conclusion: this was a {c['unverified']} whose evidence "
                           "could not be verified against the data.**")
            out.append(f"- Subsystem: {c.get('subsystem', '?')}")
            cevs = [e for e in (c.get("evidence") or []) if isinstance(e, dict)]
            cok = sum(1 for e in cevs if e.get("verified"))
            out.append(f"- **How it was found — evidence basis ({cok}/{len(cevs)} verbatim quote(s) verified):**")
            out.append(f"- Signal: {c.get('signal_reason', '(none)')}")
            out.extend(_evidence_table(cevs))
            out.append("- **Analysis (still open):**")
            out.append(f"- Hypothesis: {c.get('hypothesis', '(none)')}")
            out.append(f"- Needed for a verdict: {c.get('verification_question', '(the model did not say)')}")
            ddv = c.get("deep_dive") or {}
            if ddv:
                v = ddv.get("verdict", "failed")
                icon = {"confirmed": "🔍→confirmed", "dismissed": "🔍→dismissed",
                        "inconclusive": "🔍→still inconclusive"}.get(v, "🔍→failed")
                out.append(f"- Deep verification: {icon} — {ddv.get('reason', '')}")
            collected = ddv.get("collected") or []
            if collected:
                out.extend(_collected_block(collected, "this open question",
                                            notes=ddv.get("command_notes")))
            out.append("")

    dismissed = [d for d in (result.get("dismissed_concerns") or []) if isinstance(d, dict)]
    non_issues = result.get("non_issues") or []
    if dismissed or non_issues:
        out.append("## Judged benign / dismissed signals\n")
        for d in dismissed:
            mark = "✅" if d.get("quote_verified") else "⚠"
            tag = "(dismissed by deep verification)" if d.get("deep_dismissed") else ""
            out.append(f"- {mark} {d.get('title', '')}{tag}: {d.get('why_not_a_problem', '')}"
                       f"\n  - Counter-evidence: `{_esc(d.get('counter_evidence_quote', ''))[:120]}`")
            dd = d.get("deep_dive") or {}
            collected = dd.get("collected") or []
            if collected:
                out.extend(_collected_block(collected, "this dismissed signal",
                                            notes=dd.get("command_notes")))
        for n in non_issues:
            out.append(f"- {n}")
        out.append("")

    facts = result.get("facts") or []
    if facts:
        out.append("## Appendix: deterministic facts (rule-extracted)\n")
        out.append("> Extracted without the model from the log and collected output; the "
                   "LLM was instructed not to contradict these.\n")
        for f in facts:
            if not isinstance(f, dict):
                continue
            loc = f" (line {f['line']})" if f.get("line") else ""
            out.append(f"- **{f.get('kind', '?')}** `{_esc(str(f.get('key', '?')))}`: "
                       f"{_esc(str(f.get('value', '')))}{loc}")
        out.append("")

    _known_issues_appendix(out, result)
    _memory_appendix(out, result)

    if not show_context and (changes_text or scan_text or prefetch_text):
        out.append("## Appendix: system context (hidden in concise mode)\n")
        out.append("> System-wide collected data (system changes, cross-boot/proactive "
                   "scan, prefetched state) is omitted; run with `--verbose` to include "
                   "the commands and their output. Per-issue collected evidence stays "
                   "inline under each issue.\n")
        out.append("")
    if show_context and changes_text:
        out.append("## Appendix: system changes around the fault\n")
        out.append("> Rebooting, installing a kernel/package, suspending or remounting right "
                   "before the first fault is a causal signal — compare the timestamps.\n")
        out.append(changes_text)
        out.append("")

    if show_context and scan_text:
        out.append("## Appendix: proactive system scan / forensics data\n")
        out.append(scan_text)
        out.append("")

    if show_context and prefetch_text:
        out.append("## Appendix: prefetched system state\n")
        out.append("> Whitelisted commands run deterministically before the LLM "
                   "analysis; their output joins the evidence corpus.\n")
        out.append(prefetch_text)
        out.append("")

    if matrix_text:
        out.append("## Appendix: cross-version signature matrix\n")
        provenance = render_bundle_provenance(bundle)
        if provenance:
            out.append(provenance)
            out.append("")
        out.append(matrix_text)
        out.append("")

    if source_text:
        out.append("## Appendix: call-trace source correlation\n")
        if srcmap_version and srcmap_version not in bundle.kernel_version:
            out.append(f"> ⚠ Source tree version {srcmap_version} does not match the running kernel "
                       f"{bundle.kernel_version}; function bodies may be offset.\n")
        out.append(source_text)
        out.append("")

    out.append("---")
    out.append(_footer())
    return "\n".join(out)


def render_brief(result: dict | None, bundle: RawBundle, summary: VerifySummary) -> str:
    """Triage-sized output: verdict, findings table, next actions. No evidence dumps."""
    verdict = build_verdict(result, summary)
    out = ["# dmesg AI diagnosis (brief)", "", "```text",
           render_verdict_box(verdict), "```", ""]
    out.append(f"- Source: `{bundle.source}`  Kernel: {bundle.kernel_version}  "
               f"Distro: {bundle.distro}")
    out.append(f"- Evidence verification: {summary.rate} quotes passed verbatim matching"
               if summary.total else "- Evidence verification: no evidence quoted")
    out.append("")
    if result is None:
        out.append("> ⚠ No parseable model result — run without `--brief` or use `--json`.")
    else:
        notice = unverified_notice(result)
        if notice:
            out.append("> ⚠ " + notice[0])
            out.extend(f"> {line}" for line in notice[1:])
            out.append("")
        findings = [f for f in (result.get("findings") or []) if isinstance(f, dict)]
        if findings:
            out.append("| # | Severity | Issue | Subsystem | Root cause |")
            out.append("|---|---|---|---|---|")
            findings.sort(key=lambda f: SEV_RANK.get(_finding_sev(f), 9))
            for i, f in enumerate(findings, 1):
                sev = SEVERITY.get(_finding_sev(f), str(f.get("severity", "?")))
                out.append(f"| {i} | {sev} | {_esc(f.get('title', ''))} "
                           f"| {_esc(f.get('subsystem', '?'))} "
                           f"| {_esc(_short(f.get('root_cause_hypothesis', ''), 90))} |")
            out.append("")
        else:
            out.append("No confirmed issues.")
            out.append("")
        inconclusives = [c for c in (result.get("inconclusive_concerns") or [])
                         if isinstance(c, dict)]
        if inconclusives:
            out.append("**Open questions:**")
            for c in inconclusives[:5]:
                tag = " ⚠ unverified" if c.get("unverified") else ""
                out.append(f"- {_esc(c.get('title', ''))}{tag} — needed: "
                           f"{_esc(_short(c.get('verification_question', ''), 100))}")
            out.append("")
    out.append("---")
    out.append(_footer())
    return "\n".join(out)


# --------------------------------------------------------------- ANSI

_RESET = "\x1b[0m"
_BOLD = "\x1b[1m"
_DIM = "\x1b[2m"
_CONCLUSION = "\x1b[1;37m"  # the verdict / conclusion text itself
_CMD = "\x1b[1;36m"        # executed commands
_EVIDENCE = "\x1b[32m"     # verified log quotes / deterministic facts
_ANALYSIS = "\x1b[1;35m"   # model-authored reasoning and next steps
_CAUTION = "\x1b[33m"      # unverified / warnings

_ANSI = {
    "🔴 critical": "\x1b[1;31m",
    "🟠 high": "\x1b[1;33m",
    "🟡 medium": "\x1b[0;33m",
    "⚪ low": "\x1b[0;37m",
    "HEALTH: CRITICAL": "\x1b[1;31m",
    "HEALTH: WARNING": "\x1b[1;33m",
    "HEALTH: ATTENTION": "\x1b[33m",
    "HEALTH: UNKNOWN": "\x1b[1;35m",
    "HEALTH: UNVERIFIED": "\x1b[1;31m",
    "HEALTH: OK": "\x1b[1;32m",
    "HEALTH: NO DATA": "\x1b[1;35m",
    "DO NOW": "\x1b[1m",
}

_SEVERITY_LINES = (
    ("🔴 critical", "\x1b[1;31m"),
    ("🟠 high", "\x1b[1;33m"),
    ("🟡 medium", "\x1b[0;33m"),
    ("⚪ low", "\x1b[0;37m"),
)
_HEALTH_LINES = (
    ("HEALTH: CRITICAL", "\x1b[1;31m"),
    ("HEALTH: WARNING", "\x1b[1;33m"),
    ("HEALTH: ATTENTION", "\x1b[33m"),
    ("HEALTH: UNKNOWN", "\x1b[1;35m"),
    ("HEALTH: UNVERIFIED", "\x1b[1;31m"),
    ("HEALTH: OK", "\x1b[1;32m"),
    ("HEALTH: NO DATA", "\x1b[1;35m"),
)

_ANALYSIS_LABEL_RE = re.compile(
    r"^(\s*-\s+)((?:Root-cause hypothesis|Severity rationale|Causal chain|"
    r"🧭 Component attribution|Hypothesis|Signal|Needed for a verdict|"
    r"How to fix / next actions):)(.*)$")


def ansi_legend() -> str:
    """One-line key for the terminal color scheme (shown above colored output)."""
    return (
        f"{_DIM}Colors:{_RESET} "
        f"{_CONCLUSION}conclusion{_RESET} · "
        f"{_CMD}command{_RESET} · "
        f"{_DIM}command output{_RESET} · "
        f"{_EVIDENCE}verified evidence{_RESET} · "
        f"{_ANALYSIS}analysis{_RESET} · "
        f"{_CAUTION}caution{_RESET}"
    )


def apply_ansi(text: str) -> str:
    """Colorize the terminal report by semantic role.

    Kind      → color   → what it marks
    conclusion→ white   → verdict/summary, finding headlines (severity-colored)
    command   → cyan    → whitelisted commands the tool executed ($ ... lines)
    output    → dim     → stdout of those commands
    evidence  → green   → verbatim log quotes / deterministic facts / verified rows
    analysis  → magenta → model-authored hypothesis, causal chain, next steps
    caution   → yellow  → unverified conclusions, evidence mismatches
    """
    out: list[str] = []
    in_fence = False
    fence_is_output = False
    cmd_output = False
    in_now = False
    section = ""
    for raw in text.split("\n"):
        line = raw
        if line.startswith("```"):
            if not in_fence:
                in_fence = True
                recent = "\n".join(out[-4:])
                fence_is_output = bool(re.search(r"\$ ", recent)) or "Purpose:" in recent
                out.append(f"{_DIM}{line}{_RESET}" if fence_is_output else line)
            else:
                in_fence = False
                out.append(f"{_DIM}{line}{_RESET}" if fence_is_output else line)
                fence_is_output = False
                cmd_output = False
            continue
        if in_fence and fence_is_output:
            out.append(f"{_DIM}{line}{_RESET}" if line else "")
            continue
        if line.startswith(("### $ ", "## $ ")):
            cmd_output = True
            out.append(f"{_CMD}{line}{_RESET}")
            continue
        if line.startswith(("✅ `$ ", "⏭ `$ ", "∅ `$ ")):
            cmd_output = True
            out.append(re.sub(r"(`\$ [^`]*`)",
                              lambda m: f"{_CMD}{m.group(1)}{_RESET}", line))
            continue
        if re.match(r"^#{1,3} ", line):
            section = line.lstrip("# ").strip().lower()
            cmd_output = False
            in_now = False
            sev_code = next((code for key, code in _SEVERITY_LINES if key in line), None)
            if sev_code:
                # the finding headline IS the conclusion: color the whole line
                out.append(f"{sev_code}{line}{_RESET}")
            else:
                out.append(f"{_BOLD}{line}{_RESET}")
            continue
        if line.startswith("+---") or line.startswith("| HEALTH:"):
            in_now = False
        if line.startswith("| HEALTH:"):
            code = next((c for key, c in _HEALTH_LINES if key in line), _CONCLUSION)
            out.append(f"{code}{line}{_RESET}")
            continue
        box_sev = re.match(r"^\|\s*\d+\.\s*\[(critical|high|medium|low)\]", line)
        if box_sev:
            code = {
                "critical": "\x1b[1;31m", "high": "\x1b[1;33m",
                "medium": "\x1b[0;33m", "low": "\x1b[0;37m",
            }[box_sev.group(1)]
            out.append(f"{code}{line}{_RESET}")
            continue
        if line.strip().lstrip("| ").startswith("DO NOW"):
            in_now = True
        if in_now and re.match(r"^\|\s+\d+\.\s", line):
            out.append(f"{_ANALYSIS}{line}{_RESET}")
            continue
        if line.startswith(("## Appendix:", "---", "| ", "- ", "> ")):
            cmd_output = False
        if cmd_output and line:
            out.append(f"{_DIM}{line}{_RESET}")
            continue
        if line.startswith("| ✅ |"):
            out.append(f"{_EVIDENCE}{line}{_RESET}")
            continue
        if line.startswith(("| ⚠ |", "|⚠|")):
            out.append(f"{_CAUTION}{line}{_RESET}")
            continue
        if line.startswith(("- ✅ ", "✅ ")):
            out.append(f"{_EVIDENCE}{line}{_RESET}")
            continue
        if line.startswith(("- ⚠ ", "> ⚠")):
            out.append(f"{_CAUTION}{line}{_RESET}")
            continue
        if line.startswith(("- **Evidence basis", "- **How it was found")):
            out.append(f"{_EVIDENCE}{line}{_RESET}")
            continue
        if line.startswith("- **Conclusion"):
            out.append(f"{_CONCLUSION}{line}{_RESET}")
            continue
        if line.startswith("- **Analysis ("):
            out.append(f"{_ANALYSIS}{line}{_RESET}")
            continue
        if line.startswith(("- **Additional evidence", "- **Level")):
            if line.startswith("- **Level"):
                code = next((c for k, c in _SEVERITY_LINES if k in line), _CONCLUSION)
            else:
                code = _CMD
            out.append(f"{code}{line}{_RESET}")
            continue
        m = _ANALYSIS_LABEL_RE.match(line)
        if m:
            out.append(f"{m.group(1)}{_ANALYSIS}{m.group(2)}{_RESET}{m.group(3)}")
            continue
        if section == "overall conclusion" and line.strip() \
                and not line.startswith(("---", "- ", "|", "> ")):
            out.append(f"{_CONCLUSION}{line}{_RESET}")
            continue
        if "deterministic facts" in section and line.startswith("- "):
            out.append(f"{_EVIDENCE}{line}{_RESET}")
            continue
        for needle, code in _ANSI.items():
            if needle in line:
                line = line.replace(needle, f"{code}{needle}{_RESET}")
        if "Counter-evidence:" in line:
            line = line.replace("Counter-evidence:",
                                f"{_EVIDENCE}Counter-evidence:{_RESET}")
        out.append(line)
    return "\n".join(out)


def _known_issues_appendix(out: list[str], result: dict) -> None:
    """Show what community recall did — including "nothing" — and whether the
    model declared any match as applied/considered/rejected."""
    ki = result.get("known_issues")
    if not isinstance(ki, dict) or ki.get("status") == "disabled":
        return
    status = str(ki.get("status", ""))
    store = f"`{_esc(ki.get('store', '?'))}`"
    out.append("## Appendix: community known-issue recall\n")
    out.append("> External upstream reports/patches from the community store — "
               "context only, never evidence from this host.\n")
    if status == "no-store":
        out.append(f"- Store: {store} (not found) — recall did not run; build it "
                   f"with `dmesg-agent learn ...`.\n")
        return
    if status == "error":
        out.append(f"- Recall failed: {_esc(ki.get('error', '?'))}.\n")
        return
    total = ki.get("store_total", "?")
    if status != "matched":
        out.append(f"- Store: {store} ({total} issue(s)) — **0 matches** for the "
                   f"selected log segments; the community store did not influence "
                   f"this diagnosis.\n")
        return
    matches = [m for m in (ki.get("matches") or []) if isinstance(m, dict)]
    if not matches:
        return
    usage = {str(u.get("id")): u for u in (ki.get("usage") or [])
             if isinstance(u, dict)}
    out.append(f"- Store: {store} ({total} issue(s)) — **{len(matches)} match(es)** "
               f"injected into the analysis prompt.")
    out.append("")
    out.append("| # | Class | Title | Record | Why it matched | Segment | Model usage | Ref |")
    out.append("|---|---|---|---|---|---|---|---|")
    for m in matches:
        u = usage.get(str(m.get("id")))
        if u:
            model = f"{_esc(u.get('used', '?'))} — {_esc(_short(u.get('why', ''), 90))}"
        else:
            model = "not reported"
        record = "extracted" if m.get("extracted") == 1 else "index only"
        klass = (f"{_esc(m.get('subsystem', '?'))}/"
                 f"{_esc(m.get('fault_class', '?'))}")
        if m.get("version_tag"):
            klass += f" · {_esc(m['version_tag'])}"
        urls = m.get("urls") or []
        url = str(urls[0]) if urls else ""
        ref = (f"[link]({url})" if url.startswith(("http://", "https://"))
               and not any(c in url for c in " <>\n\t|") else "")
        out.append(
            f"| {m.get('id', '?')} | {klass} | {_esc(_short(m.get('title', ''), 90))} "
            f"| {record} | {_esc(_short(m.get('match', ''), 80))} "
            f"| {_esc(m.get('block', ''))} | {model} | {ref} |")
    out.append("")


def _memory_appendix(out: list[str], result: dict) -> None:
    """Show whether declarative memory was consulted (including zero matches)."""
    mem = result.get("memory")
    if not isinstance(mem, dict) or mem.get("status") in ("disabled", "no-store"):
        return
    # memory is optional: a user who never ran `memory build` gets no mention
    # of it in the report
    status = str(mem.get("status", ""))
    out.append("## Appendix: long-term memory recall\n")
    out.append("> Prior confirmed outcomes / extracted known issues — context only. "
               "Every evidence quote still comes from this host.\n")
    if status == "error":
        out.append(f"- Recall failed: {_esc(mem.get('error', '?'))}.\n")
        return
    if status != "matched":
        out.append("- **0 matches** for the selected log segments; memory did not "
                   "influence this diagnosis.\n")
        return
    matches = [m for m in (mem.get("matches") or []) if isinstance(m, dict)]
    out.append(f"- **{len(matches)} match(es)** injected as non-evidence context.")
    out.append("")
    out.append("| # | Class | Title | Seen | Confidence | Why it matched |")
    out.append("|---|---|---|---|---|---|")
    for m in matches:
        klass = (f"{_esc(m.get('subsystem') or '?')}/"
                 f"{_esc(m.get('fault_class') or '?')}")
        out.append(f"| {m.get('id', '?')} | {klass} | "
                   f"{_esc(_short(m.get('title', ''), 90))} | "
                   f"x{m.get('observations', 0)} | "
                   f"{float(m.get('confidence', 0)):.2f} | "
                   f"{_esc(_short(m.get('match', ''), 80))} |")
    out.append("")


def _collected_block(collected: list, subject: str,
                     notes: list | None = None) -> list[str]:
    """Commands run for one issue, with purpose, output and the model's
    interpretation of that output (markdown lines)."""
    by_cmd = {str(n.get("cmd", "")): n for n in (notes or []) if isinstance(n, dict)}
    out = ["- **Additional evidence (commands collected for %s):**" % subject]
    for ev in collected:
        status = {"ok": "✅", "skipped": "⏭", "empty": "∅"}.get(ev.get("status", "ok"), "•")
        cmd = ev.get("cmd", "")
        out.append(f"\n{status} `$ {cmd}`")
        if ev.get("why"):
            out.append(f"- Purpose: {ev.get('why', '')}")
        note = by_cmd.get(str(cmd))
        if note and note.get("finding"):
            st = note.get("status", "")
            tag = f" [{st}]" if st else ""
            out.append(f"- Meaning for this issue{tag}: {note['finding']}")
        if ev.get("output") and ev.get("status", "ok") == "ok":
            body = ev["output"]
            if not body.startswith("("):
                body = "\n".join(body.splitlines()[:15])
            out.append("```text")
            out.append(body)
            out.append("```")
        else:
            out.append("- Result: no output / skipped (inconclusive for this command)")
    out.append("")
    return out


def _deep_appendix(out: list[str], result: dict) -> None:
    sections = []
    for c in (result.get("inconclusive_concerns") or []) + (result.get("findings") or []) \
            + (result.get("dismissed_concerns") or []):
        if isinstance(c, dict) and c.get("deep_dive", {}).get("collected"):
            sections.append((c.get("title", ""), c["deep_dive"]["collected"]))
    if not sections:
        return
    out.append("## Appendix: deep-collection data\n")
    for title, collected in sections:
        out.append(f"### {title}")
        for ev in collected:
            status = {"ok": "✅", "skipped": "⏭", "empty": "∅"}[ev.get("status", "ok")]
            out.append(f"\n{status} `$ {ev['cmd']}`")
            out.append(f"- Purpose: {ev.get('why', '')}")
            if ev.get("output"):
                body = ev["output"]
                if not ev["output"].startswith("("):
                    body = "\n".join(ev["output"].splitlines()[:15])
                out.append("```text")
                out.append(body)
                out.append("```")
        out.append("")
