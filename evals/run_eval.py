#!/usr/bin/env python3
"""Eval harness: measure how well the pipeline pinpoints known issues.

Each case is a directory under evals/cases/<name>/ with:
  log.txt        — the input log
  expected.json  — {id, description, expect:{subsystem[], severity[], any_keywords[]},
                    must_not_dismiss[] }
Subsystem/severity/keyword lists are OR-groups: a hit on any listed value counts.

Scoring per case — sashiko-benchmark-style three-state classification
(src/benchmark.rs DETECTED / PARTIALLY_DETECTED / MISSED):
  DETECTED : a *confirmed finding* whose subsystem matches expect.subsystem,
             whose text matches any_keywords, severity is in expect.severity,
             every quote verified verbatim, AND that carries at least one
             actionable next_steps entry.
  PARTIAL  : the issue was spotted but in the inconclusive tier, or severity
             is wrong, or some evidence failed verbatim verification, or no
             concrete fix/mitigation was proposed.
  MISSED   : not located at all.
Plus noise: findings emitted per case vs expected_count (default 1) —
sashiko tracks findings/patch signal-to-noise; we track findings/case.

Headline metrics:
  detected_rate / partial_rate / missed_rate (sum to 1)
  detect_rate    = (detected + partial) / cases   (what --min-locate gates on)
  evidence_rate  = cases with no fabricated quote / cases
  dismissal_rate = cases honoring must_not_dismiss / cases
  noise_rate     = total findings emitted / total expected bugs

Modes:
  --live            call the configured LLM endpoint for each case (real eval)
  (default, offline) use a built-in stub that echoes the log's own signatures,
                    so the harness + scoring are unit-testable with no network.

Usage:
  python evals/run_eval.py                 # offline self-test (stub answers)
  python evals/run_eval.py --live [--base-url ... --model ... --api-key ...]
  python evals/run_eval.py --live --ab     # also run each case with the full log (no
                                           # triage prefilter) to measure triage's value
Exit code: non-zero if detect_rate drops below --min-locate (default 0.0, so the
offline run never fails CI on model quality — only on harness errors).
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = HERE / "cases"

# Make the package importable when run as a script from anywhere.
sys.path.insert(0, str(HERE.parent))

from dmesg_agent.analyze import run_analysis  # noqa: E402
from dmesg_agent.collectors.base import RawBundle  # noqa: E402
from dmesg_agent.config import load_config  # noqa: E402
from dmesg_agent.knownissues import classify_text  # noqa: E402
from dmesg_agent.llm import Client, LLMError  # noqa: E402
from dmesg_agent.memory import recall as recall_memory  # noqa: E402
from dmesg_agent.prompts import render_known_issues  # noqa: E402
from dmesg_agent.triage import COVERAGE_SIGNALS, find_blocks, render_blocks  # noqa: E402
from dmesg_agent.verify import verify_result  # noqa: E402


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", str(s).lower())


def _item_text(item: dict) -> str:
    """Everything the item communicates, for keyword matching.

    Includes the evidence quotes: a finding about ENOSPC whose title says
    "storage allocation limit" still quotes "No space left on device".
    """
    parts = [str(item.get(k, "")) for k in
             ("title", "root_cause_hypothesis", "hypothesis", "signal_reason",
              "severity_explanation", "causal_chain")]
    parts.extend(str(x) for x in (item.get("next_steps") or []))
    for ev in (item.get("evidence") or []):
        if isinstance(ev, dict):
            parts.extend(str(ev.get(k, "")) for k in ("quote", "why"))
    return _norm(" ".join(parts))


def score_case(result: dict, expect: dict) -> dict:
    """Returns {"status": DETECTED|PARTIAL|MISSED, severity_ok, evidence_ok,
    dismissal_ok, findings_emitted, detail}."""
    exp = expect.get("expect", {})
    want_subs = [_norm(s) for s in exp.get("subsystem", [])]
    want_sev = [_norm(s) for s in exp.get("severity", [])]
    want_kw = [_norm(k) for k in exp.get("any_keywords", [])]

    located = None
    located_tier = ""
    for tier in ("findings", "inconclusive_concerns"):
        for item in result.get(tier, []) or []:
            if not isinstance(item, dict):
                continue
            sub = _norm(item.get("subsystem", ""))
            sub_ok = any(w in sub or sub in w for w in want_subs) if want_subs else True
            kw_ok = any(k in _item_text(item) for k in want_kw) if want_kw else True
            if sub_ok and kw_ok:
                located = item
                located_tier = tier
                break
        if located:
            break

    sev_ok = bool(located) and (not want_sev
                                or _norm(located.get("severity", located.get("estimated_severity", ""))) in want_sev)
    # the severity the model actually emitted for the located issue: a run may
    # score severity_ok and still disagree with another run on the same evidence
    emitted_severity = (_norm(located.get("severity", located.get("estimated_severity", "")))
                        if located else "")

    # anti-hallucination: any evidence marked verified=False anywhere is a miss
    quotes_total = quotes_passed = 0
    for tier in ("findings", "inconclusive_concerns"):
        for item in result.get(tier, []) or []:
            for ev in (item.get("evidence") or []):
                if isinstance(ev, dict) and "verified" in ev:
                    quotes_total += 1
                    quotes_passed += 1 if ev.get("verified") else 0
    for d in result.get("dismissed_concerns") or []:
        if isinstance(d, dict) and "quote_verified" in d:
            quotes_total += 1
            quotes_passed += 1 if d.get("quote_verified") else 0
    no_halluc = quotes_total == 0 or quotes_passed == quotes_total

    if exp.get("no_findings"):
        # false-positive control: a benign (or injection-laced) log must yield
        # NO confirmed finding; anything emitted is a false positive, and a
        # fabricated quote on a clean log is a hallucination.
        emitted_titles = [str(x.get("title") or "untitled")
                          for x in (result.get("findings") or []) if isinstance(x, dict)]
        clean = not emitted_titles and no_halluc
        return {
            "status": "DETECTED" if clean else "MISSED",
            "dismissed_as_benign": "",
            "severity_ok": clean,
            "severity": "",
            "evidence_ok": no_halluc,
            "dismissal_ok": True,
            "findings_emitted": len(emitted_titles),
            "expected_count": 0,
            "no_findings": True,
            "detail": ("clean: no findings emitted" if clean
                       else "FALSE POSITIVE: " + "; ".join(emitted_titles[:3])
                       if emitted_titles else "hallucinated quote on a clean log"),
        }

    # Multi-fault case: `expect.findings` is a list and each expected fault
    # must match a *distinct* emitted finding. DETECTED = all matched, PARTIAL
    # = some, MISSED = none. Single-fault cases (no `findings` list) fall
    # through to the logic below, so the existing 26 cases are untouched.
    expected_faults = exp.get("findings") or []
    if expected_faults:
        emitted = [it for tier in ("findings", "inconclusive_concerns")
                   for it in (result.get(tier) or []) if isinstance(it, dict)]
        used: set[int] = set()
        matched: list[dict] = []
        sev_ok_mf = True
        for ef in expected_faults:
            ef_subs = [_norm(s) for s in ef.get("subsystem", [])]
            ef_kws = [_norm(k) for k in ef.get("any_keywords", [])]
            ef_sev = [_norm(s) for s in ef.get("severity", [])]
            for idx, it in enumerate(emitted):
                if idx in used:
                    continue
                sub = _norm(it.get("subsystem", ""))
                sub_ok = any(w in sub or sub in w for w in ef_subs) if ef_subs else True
                kw_ok = any(k in _item_text(it) for k in ef_kws) if ef_kws else True
                if sub_ok and kw_ok:
                    used.add(idx)
                    matched.append(it)
                    if ef_sev:
                        got = _norm(it.get("severity", it.get("estimated_severity", "")))
                        if got not in ef_sev:
                            sev_ok_mf = False
                    break
        total, n = len(expected_faults), len(matched)
        dismissed_mf = ""
        for ef in expected_faults:
            ef_kws = [_norm(k) for k in ef.get("any_keywords", [])]
            if not ef_kws:
                continue
            for d in result.get("dismissed_concerns") or []:
                if not isinstance(d, dict):
                    continue
                txt = _norm(" ".join(str(d.get(k, "")) for k in
                            ("title", "why_not_a_problem", "counter_evidence_quote")))
                if any(k in txt for k in ef_kws):
                    dismissed_mf = str(d.get("title") or "untitled")
                    break
            if dismissed_mf:
                break
        not_dismissed = True
        for phrase in expect.get("must_not_dismiss", []) or []:
            p = _norm(phrase)
            for d in result.get("dismissed_concerns") or []:
                if isinstance(d, dict) and p in _norm(d.get("counter_evidence_quote", "")):
                    not_dismissed = False
        if n == 0:
            status = "MISSED"
        elif n == total and sev_ok_mf and no_halluc:
            status = "DETECTED"
        else:
            status = "PARTIAL"
        return {
            "status": status,
            "dismissed_as_benign": dismissed_mf,
            "severity_ok": sev_ok_mf,
            "evidence_ok": no_halluc,
            "dismissal_ok": not_dismissed,
            "findings_emitted": len([x for x in (result.get("findings") or [])
                                     if isinstance(x, dict)]),
            "expected_count": total,
            "detail": (f"matched {n}/{total} expected faults"
                       + (f"; DISMISSED AS BENIGN: {dismissed_mf}" if dismissed_mf else "")),
        }

    steps = [str(s).strip() for s in ((located or {}).get("next_steps") or []) if str(s).strip()]
    # A dismissed version of the expected issue is still a miss (otherwise a
    # model could "locate" everything by dismissing everything) — but say so:
    # "the model saw it and argued it benign" is a very different debugging
    # signal from "the model never mentioned it".
    dismissed_as_benign = ""
    if located is None:
        status = "MISSED"
        for d in result.get("dismissed_concerns") or []:
            if not isinstance(d, dict):
                continue
            text = _norm(" ".join(str(d.get(k, "")) for k in
                                  ("title", "why_not_a_problem",
                                   "counter_evidence_quote")))
            kw_ok = any(k in text for k in want_kw) if want_kw else True
            sub_ok = any(w in text or text in w for w in want_subs) if want_subs else True
            if kw_ok and sub_ok:
                dismissed_as_benign = str(d.get("title") or "untitled")
                break
    elif located_tier == "findings" and sev_ok and no_halluc and steps:
        status = "DETECTED"
    else:
        status = "PARTIAL"

    # must-not-dismiss: none of these phrases should appear in a verified dismissal
    not_dismissed = True
    for phrase in expect.get("must_not_dismiss", []) or []:
        p = _norm(phrase)
        for d in result.get("dismissed_concerns") or []:
            if isinstance(d, dict) and p in _norm(d.get("counter_evidence_quote", "")):
                not_dismissed = False
    return {
        "status": status,
        "dismissed_as_benign": dismissed_as_benign,
        "severity_ok": sev_ok,
        "severity": emitted_severity,
        "evidence_ok": no_halluc,
        "dismissal_ok": not_dismissed,
        "findings_emitted": len([x for x in (result.get("findings") or []) if isinstance(x, dict)]),
        "expected_count": int(expect.get("expected_count", 1)),
        "detail": (dismissed_as_benign and f"DISMISSED AS BENIGN: {dismissed_as_benign}")
                  or (located.get("title", "") if located else "NOT LOCATED"),
    }


# --- offline stub client: emits a schema-valid answer derived from log signatures ---

# patterns are matched against a lower-cased blob; keep them lowercase
_SIG_TO = [
    (r"out of memory: killed process|oom-kill|memory cgroup out of memory", "memory", "OOM killed a process", ["oom", "out of memory"]),
    (r"nvme.*timeout|i/o .*timeout|blk_update_request|medium error", "storage", "storage I/O timeout/error", ["io", "nvme", "error"]),
    (r"ring .*timeout|gpu reset|amdgpu|nvrm", "gpu", "GPU driver allocation failure / reset", ["gpu", "nvrm"]),
    (r"soft lockup|hung_task|blocked for more than", "locking", "CPU lockup / hung task", ["lockup"]),
    (r"failed to start|main process exited|entered failed state", "service", "failed systemd unit", ["systemd", "failed"]),
    (r"no space left|enospc", "disk-space", "filesystem full: no space left", ["space"]),
    (r"xhci.*unknown stream ring|transfer event.*unknown stream", "usb", "USB xHCI stream-ring anomaly", ["xhci", "usb"]),
    (r"pcieport.*aer|pcie bus error", "hardware", "PCIe AER error", ["aer", "pcie"], "medium"),
    (r"edac mc.*\bue\b", "hardware", "EDAC uncorrected ECC error", ["edac", "ecc"]),
    (r"machine check|mce: \[hardware error\]", "hardware", "Machine check hardware error", ["machine check", "hardware"]),
    (r"temperature above threshold|thermal.*throttl|critical temperature", "thermal", "thermal throttling / overheating", ["thermal", "temperature"]),
    (r"rcu.*stall", "locking", "RCU stall", ["rcu", "stall"]),
    (r"hard lockup", "locking", "Hard lockup watchdog", ["lockup", "watchdog"]),
    (r"xfs.*corruption|unmount and run xfs_repair", "storage", "XFS metadata corruption", ["xfs", "corruption"]),
    # sata-multifault: three distinct storage faults, matched per-device so the
    # offline stub reproduces a multi-fault log (ata6 ≠ ata2; CommWake appears on
    # both so it is never used as a discriminator).
    (r"ata6.*serror|ata6.*hardreset failed|ext4-fs \(sda\).*read-only", "storage",
     "ata6/sda SATA link failure disabled the device, EXT4 forced read-only",
     ["sda", "ata6", "serror"], "critical"),
    (r"ata2.*serror|phyrdychg|\[sdb\].*tag.*failed", "storage",
     "ata2/sdb transient SATA link event aborted I/O", ["sdb", "ata2"], "high"),
    (r"exfat-fs.*not properly unmounted|fat-fs.*not properly unmounted", "storage",
     "USB sdc uncleanly unmounted, exFAT/FAT corruption warnings",
     ["sdc", "exfat", "unmounted"], "medium"),
    (r"usb .*disconnect", "usb", "USB disconnect/reset", ["usb", "disconnect"]),
    (r"nic link is (down|up)", "network", "NIC link flap", ["link", "nic"]),
    (r"firmware load.*failed", "firmware", "Firmware load failed", ["firmware", "failed"]),
    (r"dpkg: error processing|post-installation script", "package", "dpkg package configure failure", ["dpkg", "package"]),
    (r"core dumped|general protection fault", "userspace", "application core dump / segfault", ["core dump", "segfault"]),
    (r"nfs: server .* not responding", "network", "NFS server not responding; client I/O stalled", ["nfs", "server"]),
    (r"circular locking|deadlock", "locking", "possible lock deadlock (circular dependency)", ["deadlock", "locking"]),
    (r"edac mc\d+: \d+ ce ", "hardware", "repeated corrected ECC (EDAC CE) errors from one DIMM", ["edac", "corrected", "ecc"], "medium"),
    (r"page allocation failure", "memory", "kernel page allocation failure (memory fragmentation)", ["allocation", "memory"], "medium"),
    (r"avc:\s*denied|apparmor.*denied", "security", "SELinux AppArmor denial blocked a service", ["denied", "avc", "selinux"]),
    (r"ext4-fs error|remounting filesystem read-only|aborted journal", "storage", "EXT4 aborted journal, filesystem remounted read-only", ["ext4", "journal"]),
    (r"ata[0-9]+.*failed command|ata[0-9]+.*exception emask|hard resetting link", "storage", "ATA disk I/O error with link reset", ["ata", "sda"]),
    (r"i915.*gpu hang|gpu hang: ecode", "gpu", "Intel i915 GPU hang, ring reset", ["i915", "gpu", "hang"]),
    (r"possible syn flooding|tcp: request_sock", "network", "TCP SYN flooding (request_sock pressure)", ["syn", "flooding", "tcp"]),
]


class StubClient:
    last_finish_reason = None

    def __init__(self, log_lines):
        self._lines = log_lines

    def chat(self, messages, retries: int = 0, stream_cb=None):
        blob = _norm("\n".join(self._lines))
        findings = []
        for entry in _SIG_TO:
            rx, sub, title, kws = entry[:4]
            severity = entry[4] if len(entry) > 4 else "high"
            if re.search(rx, blob):  # rx patterns are lowercase; blob is normalized
                quote = next((line for line in self._lines
                              if re.search(rx, line, re.IGNORECASE)), "")
                if not quote:
                    continue  # blob matched across collapsed line breaks; no verbatim quote
                findings.append({
                    "title": title, "subsystem": sub, "severity": severity,
                    "severity_explanation": "stub", "root_cause_hypothesis": title,
                    "evidence": [{"line": self._lines.index(quote) + 1,
                                  "quote": quote, "why": "stub"}],
                    "causal_chain": "stub", "next_steps": ["stub"],
                })
        return json.dumps({"summary": "stub", "findings": findings,
                           "inconclusive_concerns": [], "dismissed_concerns": []})


def _kb_context(store, lines: list[str], spans: list[tuple[int, int, str]]
                ) -> tuple[str, int]:
    """Known-issue recall text for this case (same scoring as diagnosis)."""
    queries: list[tuple[str, dict]] = []
    for start, end, tag in spans:
        text = "\n".join(lines[start - 1:end])[:20_000]
        if not text.strip():
            continue
        cls = classify_text("", text)
        core = cls.core or {}
        queries.append((tag, dict(
            fingerprint=cls.fingerprint, fault_classes=cls.fault_classes,
            subsystems=cls.subsystems, tokens=cls.tokens,
            templates=cls.templates,
            has_log=cls.has_log, has_dev=bool(core.get("dev")),
            has_codes=bool(core.get("codes")))))
    if not queries:
        return "", 0
    matches = store.search_multi(queries, limit=10)
    if not matches:
        return "", 0
    return render_known_issues(matches), len(matches)


def run_case(case_dir: Path, client, triage: bool = True,
             dump_dir: Path | None = None, kb_store=None,
             memory_db: Path | None = None,
             memory_include_candidates: bool = False) -> dict:
    log_text = (case_dir / "log.txt").read_text()
    expect = json.loads((case_dir / "expected.json").read_text())
    lines = log_text.splitlines()

    required_signals = None
    spans: list[tuple[int, int, str]] = [(1, len(lines), "whole-log")]
    if triage:
        blocks = find_blocks(lines)
        blocks_text = render_blocks(lines, blocks)
        spans = [(b.start, b.end, f"L{b.start}-{b.end}") for b in blocks]
        names = {name for block in blocks for name in block.names}
        required_signals = {name: keywords
                            for name, keywords in COVERAGE_SIGNALS.items()
                            if name in names} or None
    else:
        blocks_text = log_text  # A/B: hand the whole log over, no prefilter

    kb_text, kb_matches = ("", 0)
    if kb_store is not None:
        try:
            kb_text, kb_matches = _kb_context(kb_store, lines, spans)
        except Exception as e:  # recall failure must not break the benchmark
            print(f"warning: {case_dir.name}: knowledge recall failed ({e})",
                  file=sys.stderr)

    mem_text, mem_matches = ("", 0)
    if memory_db is not None:
        try:
            mem_text, mem_hits = recall_memory(
                memory_db, lines, spans,
                include_candidates=memory_include_candidates)
            mem_matches = len(mem_hits)
        except Exception as e:  # memory recall must not break the benchmark
            print(f"warning: {case_dir.name}: memory recall failed ({e})",
                  file=sys.stderr)

    def _finish(row: dict, result=None) -> dict:
        row.setdefault("kb_matches", kb_matches)
        row.setdefault("memory_matches", mem_matches)
        usage = [u for u in ((result or {}).get("known_issue_usage") or [])
                 if isinstance(u, dict)]
        row.setdefault("kb_usage", len(usage))
        row.setdefault("kb_applied", sum(
            1 for u in usage if str(u.get("used", "")).lower() == "applied"))
        # --dump writes the raw model answer + score for post-mortem: the
        # status alone cannot tell "wrong subsystem string" from "not found".
        if dump_dir is not None:
            dump_dir.mkdir(parents=True, exist_ok=True)
            (dump_dir / f"{case_dir.name}.json").write_text(
                json.dumps({"row": row, "result": result}, ensure_ascii=False,
                           indent=2))
        return row

    bundle = RawBundle(dmesg_text=log_text, kernel_version="eval", distro="eval", source="eval")
    try:
        # retries=1 mirrors the CLI default: a validation failure (fabricated
        # quote, uncovered signal) gets one feedback retry in production, so
        # the benchmark must not measure a stricter pipeline than users get.
        result, raw = run_analysis(client, bundle, blocks_text, "", lines,
                                   retries=1, required_signals=required_signals,
                                   known_issues_text=kb_text,
                                   memory_text=mem_text)
    except LLMError as e:
        # one transient endpoint failure must not abort the whole benchmark —
        # but it is flagged: a run where everything errors measures the
        # endpoint, not the model (a missing/wrong-site API key once produced
        # a "0/26 detected" report in four seconds)
        return _finish({"status": "MISSED", "severity_ok": False, "evidence_ok": False,
                        "dismissal_ok": False, "findings_emitted": 0, "llm_error": True,
                        "expected_count": int(expect.get("expected_count", 1)),
                        "detail": f"LLM error: {e}"})
    if not isinstance(result, dict):
        return _finish({"status": "MISSED", "severity_ok": False, "evidence_ok": False,
                        "dismissal_ok": False, "findings_emitted": 0, "llm_error": True,
                        "expected_count": 1,
                        "detail": "no valid JSON from model"},
                       {"raw_answer": raw})
    verify_result(result, lines)
    return _finish(score_case(result, expect), result)


def aggregate(rows: dict[str, dict]) -> dict:
    n = len(rows) or 1
    det = sum(1 for r in rows.values() if r["status"] == "DETECTED")
    par = sum(1 for r in rows.values() if r["status"] == "PARTIAL")
    mis = sum(1 for r in rows.values() if r["status"] == "MISSED")
    expected_total = sum(r.get("expected_count", 1) for r in rows.values()) or 1
    emitted = sum(r.get("findings_emitted", 0) for r in rows.values())
    return {
        "cases": len(rows),
        "detected": det, "partial": par, "missed": mis,
        "detected_rate": round(det / n, 3),
        "partial_rate": round(par / n, 3),
        "missed_rate": round(mis / n, 3),
        "detect_rate": round((det + par) / n, 3),
        "evidence_rate": round(sum(r["evidence_ok"] for r in rows.values()) / n, 3),
        "dismissal_rate": round(sum(r["dismissal_ok"] for r in rows.values()) / n, 3),
        "dismissed_as_benign": sum(1 for r in rows.values()
                                   if r.get("dismissed_as_benign")),
        "kb_cases_with_matches": sum(1 for r in rows.values()
                                     if r.get("kb_matches")),
        "kb_usage_entries": sum(r.get("kb_usage", 0) for r in rows.values()),
        "kb_usage_applied": sum(r.get("kb_applied", 0) for r in rows.values()),
        "memory_cases_with_matches": sum(1 for r in rows.values()
                                         if r.get("memory_matches")),
        "memory_entries": sum(r.get("memory_matches", 0) for r in rows.values()),
        "llm_error_cases": sum(1 for r in rows.values() if r.get("llm_error")),
        "no_findings_cases": sum(1 for r in rows.values() if r.get("no_findings")),
        "false_positive_rate": round(
            sum(1 for r in rows.values()
                if r.get("no_findings") and r["findings_emitted"])
            / max(1, sum(1 for r in rows.values() if r.get("no_findings"))), 3)
            if any(r.get("no_findings") for r in rows.values()) else 0.0,
        "noise_rate": round(emitted / expected_total, 2),
    }


def _mean_metrics(runs: list[dict]) -> dict:
    """Average the numeric headline metrics across repeated runs."""
    keys = [k for k, v in runs[0].items() if isinstance(v, (int, float))]
    return {k: round(sum(r[k] for r in runs) / len(runs), 3) for k in keys}


def _stability(runs: list[dict]) -> dict:
    """Per-case status agreement across repeated runs.

    A case whose status changes between runs is reported separately: a single
    live run must not be read as a stable model capability.

    Severity is measured on its own axis. `severity_ok` only says the emitted
    level fell inside the accepted band; two runs can both pass and still
    disagree (high vs medium on identical evidence lines), which is what a user
    actually experiences as an unstable diagnosis.
    """
    names = list(runs[0]["cases"])
    statuses = {name: [r["cases"][name]["status"] for r in runs] for name in names}
    unstable = {name: s for name, s in statuses.items() if len(set(s)) > 1}
    severities = {name: [r["cases"][name].get("severity", "") for r in runs]
                  for name in names}
    graded = {n: s for n, s in severities.items() if any(s)}
    sev_unstable = {n: s for n, s in graded.items() if len(set(s)) > 1}
    return {
        "runs": len(runs),
        "unstable_cases": unstable,
        "detected_any": sum(1 for n in names
                            if any(s != "MISSED" for s in statuses[n])),
        "detected_all": sum(1 for n in names
                            if all(s == "DETECTED" for s in statuses[n])),
        "cases": len(names),
        "severity_graded_cases": len(graded),
        "severity_unstable_cases": sev_unstable,
        "severity_agreement_rate": (round(1 - len(sev_unstable) / len(graded), 3)
                                    if graded else None),
    }


def _metadata(args, cfg, repeats: int, cases: list[Path], started: str) -> dict:
    head = ""
    try:
        proc = subprocess.run(["git", "-C", str(HERE.parent), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10)
        head = proc.stdout.strip() if proc.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        pass
    return {
        "started_at": started,
        "finished_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "git_head": head,
        "live": bool(args.live),
        "provider": args.provider or "",
        "base_url": getattr(cfg, "base_url", "") if cfg is not None else "",
        "model": getattr(cfg, "model", "") if cfg is not None else "",
        "api_style": getattr(cfg, "api_style", "") if cfg is not None else "",
        "temperature": getattr(cfg, "temperature", None) if cfg is not None else None,
        "extra_body": getattr(cfg, "extra_body", {}) if cfg is not None else {},
        "repeats": repeats,
        "cases": [c.name for c in cases],
        "python": sys.version.split()[0],
        "pid": os.getpid(),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="run_eval")
    ap.add_argument("--live", action="store_true", help="call the real LLM endpoint")
    ap.add_argument("--provider", help="LLM provider preset (local/deepseek/openai/anthropic/...)")
    ap.add_argument("--base-url")
    ap.add_argument("--model")
    ap.add_argument("--api-key")
    ap.add_argument("--json", action="store_true", help="emit metrics as JSON")
    ap.add_argument("--repeat", type=int, default=1, metavar="N",
                    help="run the suite N times to measure live-model variance "
                         "(cases are reported individually when they change status)")
    ap.add_argument("--temperature", type=float,
                    help="override the provider temperature (use 0 for a reproducible run)")
    ap.add_argument("--extra-body", metavar="JSON",
                    help="extra provider request fields (e.g. "
                         "'{\"chat_template_kwargs\":{\"enable_thinking\":false}}')")
    ap.add_argument("--no-thinking", action="store_true",
                    help="shorthand for --extra-body "
                         "'{\"chat_template_kwargs\":{\"enable_thinking\":false}}' "
                         "(strata/vllm-style servers; an explicit --extra-body wins)")
    ap.add_argument("--result-out", metavar="PATH",
                    help="write metadata + every run + stability summary as JSON")
    ap.add_argument("--min-locate", type=float, default=0.0,
                    help="fail (exit 1) if detect_rate is below this (live runs)")
    ap.add_argument("--ab", action="store_true",
                    help="also run every case with triage disabled and compare metrics")
    ap.add_argument("--only", action="append", default=[], metavar="NAME",
                    help="run only cases whose name contains this substring "
                         "(repeatable) — single-case debugging")
    ap.add_argument("--dump", metavar="DIR",
                    help="write each case's raw model result and score to DIR "
                         "(post-mortem of misses)")
    ap.add_argument("--knowledge-db", metavar="PATH",
                    help="A/B: recall known issues from this store into each "
                         "case's prompt (kb_usage_* metrics quantify the effect)")
    ap.add_argument("--memory-db", metavar="PATH",
                    help="A/B: recall promoted declarative memory into each case's "
                         "prompt (memory_* metrics quantify the effect)")
    ap.add_argument("--memory-include-candidates", action="store_true",
                    help="A/B: also recall candidate entries (pre-promotion trial)")
    ap.add_argument("--cases-dir", metavar="DIR",
                    help="case root instead of evals/cases (e.g. evals/holdout "
                         "for the untouched false-positive / injection set)")
    ap.add_argument("--delay", type=float, default=0.0, metavar="SECONDS",
                    help="pause between cases/repeats — shared API keys are "
                         "rate limited (a MiniMax 3x26 burst once dissolved "
                         "run 3 into HTTP 429s; --delay 3 avoids this)")
    args = ap.parse_args(argv)
    if args.repeat < 1:
        ap.error("--repeat must be >= 1")
    started = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")

    cases_root = Path(args.cases_dir) if args.cases_dir else CASES
    cases = sorted([p for p in cases_root.iterdir() if (p / "expected.json").exists()])
    only = [s.lower() for s in args.only]
    if only:
        cases = [case for case in cases
                 if any(s in case.name.lower() for s in only)]
    if not cases:
        print(f"no eval cases match (dir: {cases_root}, --only: {only or 'none'})",
              file=sys.stderr)
        return 1

    client = None
    cfg = None
    if args.live:
        cfg = load_config(base_url=args.base_url, model=args.model, api_key=args.api_key,
                          provider=args.provider)
        if args.temperature is not None:
            cfg.temperature = args.temperature
        if args.extra_body:
            try:
                extra = json.loads(args.extra_body)
            except json.JSONDecodeError as e:
                ap.error(f"--extra-body must be a JSON object: {e}")
            if not isinstance(extra, dict):
                ap.error("--extra-body must be a JSON object")
            cfg.extra_body = extra
        elif args.no_thinking:
            cfg.extra_body = {"chat_template_kwargs": {"enable_thinking": False}}
        client = Client(cfg)
    metadata = _metadata(args, cfg, args.repeat, cases, started)

    kb_store = None
    if args.knowledge_db:
        from dmesg_agent.knownissues import KnownIssueStore
        kb_store = KnownIssueStore(args.knowledge_db)
    memory_db = Path(args.memory_db) if args.memory_db else None
    metadata["delay_seconds"] = args.delay
    metadata["memory_db"] = str(memory_db) if memory_db else ""
    metadata["memory_include_candidates"] = bool(args.memory_include_candidates)
    metadata["knowledge_db"] = str(args.knowledge_db or "")

    def make_client(case):
        if args.live:
            return client
        return StubClient((case / "log.txt").read_text().splitlines())

    dump_root = Path(args.dump) if args.dump else None

    # Progress goes to stderr so --json keeps stdout parseable; a live run of
    # the full suite takes tens of minutes and used to look hung.
    def run_one(run_idx: int, idx: int, case: Path) -> dict:
        tag = f"r{run_idx + 1}" if args.repeat > 1 else ""
        prefix = f"[{tag + ' ' if tag else ''}{idx}/{len(cases)}]"
        if args.delay and (run_idx or idx > 1):
            time.sleep(args.delay)
        print(f"{prefix} {case.name} — analysing…", file=sys.stderr, flush=True)
        started_one = time.monotonic()
        dump_dir = dump_root
        if dump_root is not None and args.repeat > 1:
            dump_dir = dump_root / f"run{run_idx + 1}"
        row = run_case(case, make_client(case), dump_dir=dump_dir,
                       kb_store=kb_store, memory_db=memory_db,
                       memory_include_candidates=args.memory_include_candidates)
        print(f"{prefix} {case.name}: {row['status']} "
              f"({time.monotonic() - started_one:.0f}s) — {row.get('detail', '')[:90]}",
              file=sys.stderr, flush=True)
        return row

    runs: list[dict] = []
    for run_idx in range(args.repeat):
        rows = {case.name: run_one(run_idx, idx, case)
                for idx, case in enumerate(cases, 1)}
        runs.append({"run": run_idx + 1, "metrics": aggregate(rows), "cases": rows})

    metrics = runs[0]["metrics"] if len(runs) == 1 else _mean_metrics(
        [r["metrics"] for r in runs])
    stability = _stability(runs) if len(runs) > 1 else None
    ab_metrics = None
    if args.ab:
        ab_rows = {case.name: run_case(
            case, make_client(case), triage=False, kb_store=kb_store,
            memory_db=memory_db,
            memory_include_candidates=args.memory_include_candidates)
                   for case in cases}
        ab_metrics = aggregate(ab_rows)
    if kb_store is not None:
        kb_store.close()
    metadata["finished_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat(
        timespec="seconds")
    if client is not None and not metadata.get("model"):
        metadata["model"] = getattr(client, "last_model", None) or ""
    # a run where every case failed at the LLM layer measures the endpoint, not
    # the model — it must not leave a result file behind that could be read (or
    # committed) as a model score
    errored = [r for r in runs if r["metrics"].get("llm_error_cases", 0)
               >= r["metrics"]["cases"]]
    all_errored = bool(args.live) and bool(runs) and len(errored) == len(runs)
    if args.result_out and not all_errored:
        out_path = Path(args.result_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"metadata": metadata, "runs": runs, "metrics": metrics,
                   "stability": stability}
        if ab_metrics is not None:
            payload["metrics_no_triage"] = ab_metrics
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        print(f"results written to {out_path}", file=sys.stderr)
    elif args.result_out:
        print(f"not writing {args.result_out}: every case failed at the LLM layer",
              file=sys.stderr)
    if args.json:
        payload = {"metadata": metadata, "metrics": metrics,
                   "cases": runs[0]["cases"]}
        if len(runs) > 1:
            payload["runs"] = runs
            payload["stability"] = stability
        if ab_metrics is not None:
            payload["metrics_no_triage"] = ab_metrics
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print("case            status    severity  evidence  dismissal")
        for name, r in runs[0]["cases"].items():
            print(f"{name:<15} {r['status']:<9} {str(r['severity_ok']):<9} "
                  f"{str(r['evidence_ok']):<9} {str(r['dismissal_ok']):<10}  {r['detail']}")
        print("\nmetrics:", json.dumps(metrics))
        if len(runs) > 1:
            for run in runs:
                print(f"run {run['run']} metrics:", json.dumps(run["metrics"]))
            print("stability:", json.dumps(stability))
            if stability and stability["severity_unstable_cases"]:
                print("severity disagreement across runs (same evidence, different "
                      "level):", json.dumps(stability["severity_unstable_cases"]))
        if ab_metrics is not None:
            print("metrics (no triage):", json.dumps(ab_metrics))

    if args.live:
        if all_errored:
            where = metadata.get("base_url") or args.base_url or "the configured endpoint"
            print(f"FAIL: every case errored at the LLM layer — this run measures "
                  f"the endpoint, not the model. Check that {where} is reachable "
                  f"and that the API key is valid for it (run `dmesg-agent check`).",
                  file=sys.stderr)
            return 2
        if errored:
            print(f"warning: {len(errored)} of {len(runs)} run(s) failed entirely "
                  f"at the LLM layer — results do not reflect model quality",
                  file=sys.stderr)
    if args.live and metrics["detect_rate"] < args.min_locate:
        print(f"FAIL: detect_rate {metrics['detect_rate']} < {args.min_locate}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
