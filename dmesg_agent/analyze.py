"""Analysis orchestration v2: first-pass three-tier routing → deep collection for
inconclusive concerns → verdict re-verification."""

from __future__ import annotations

import json
import sys
import time

from .collectors.base import RawBundle
from .llm import parse_json_response
from .playbooks import run_deep
from .prompts import build_messages, build_verdict_messages, feedback_message
from .verify import Corpus, normalize


def _quote_exists(quote: str, corpus: Corpus) -> bool:
    q = normalize(str(quote))
    return bool(q) and corpus.find(q) is not None


def _check_evidences(items: list, field: str, label: str, corpus: Corpus, errors: list[str]) -> None:
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append(f"{label}[{i}] must be an object")
            continue
        if not item.get("title"):
            errors.append(f"{label}[{i}] is missing title")
        evs = item.get("evidence") or []
        if not evs:
            errors.append(f"{label}[{i}] is missing evidence: every conclusion or suspicion must carry verbatim log evidence")
        for j, ev in enumerate(evs):
            q = ev.get("quote", "") if isinstance(ev, dict) else ""
            if not _quote_exists(q, corpus):
                errors.append(
                    f"{label}[{i}].evidence[{j}] quote was not found verbatim in the original log; "
                    f"copy it verbatim from the provided data or remove it: {str(q)[:80]!r}"
                )
            line = ev.get("line") if isinstance(ev, dict) else None
            if line is not None:
                try:
                    n = int(line)
                except (TypeError, ValueError):
                    errors.append(f"{label}[{i}].evidence[{j}] line must be an integer "
                                  f"line number, got {line!r}")
                    continue
                if not 1 <= n <= len(corpus):
                    errors.append(f"{label}[{i}].evidence[{j}] line {n} is outside the "
                                  f"{len(corpus)}-line corpus")
        if field and not str(item.get(field, "")).strip():
            errors.append(f"{label}[{i}] is missing {field} (a required field of the three-tier routing)")


SEVERITIES = {"critical", "high", "medium", "low"}
ATTRIBUTIONS = {"driver", "kernel", "firmware", "bios", "userspace",
                "hardware", "platform", "unknown"}
KB_USAGE_STATES = {"applied", "considered", "rejected"}


def _check_attribution(f: dict, i: int, errors: list[str]) -> None:
    """attribution is an optional label; if present it must name a known component."""
    if "attribution" not in f:
        return
    text = f.get("attribution")
    if not isinstance(text, str) or not text.strip():
        errors.append(f"findings[{i}] attribution must be a non-empty string "
                      f"(component — reason) or omitted")
        return
    head = text.strip().split("—", 1)[0].split(":", 1)[0].split(None, 1)[0].strip().lower()
    if head not in ATTRIBUTIONS:
        errors.append(
            f"findings[{i}] attribution must start with one of "
            f"{'/'.join(sorted(ATTRIBUTIONS))}, got {text[:40]!r}")


def _check_known_issue_usage(result: dict, known_issue_ids: list | None,
                             errors: list[str]) -> None:
    """Rule 8 needs teeth: when KB records were injected, the model must
    account for every one — an unauditable usage claim (skipped, invented or
    free-form) is the same gap severity/next_steps enforcement closed."""
    usage = result.get("known_issue_usage")
    if known_issue_ids is None:
        return  # caller does not track injections; nothing to audit against
    ids: set[int] = set()
    for raw in known_issue_ids:
        try:
            ids.add(int(raw))
        except (TypeError, ValueError):
            continue
    if not ids:
        if isinstance(usage, list) and usage:
            errors.append("known_issue_usage was filled, but no known-issue records "
                          "were injected; never invent record ids or usage claims")
        return
    if not isinstance(usage, list):
        errors.append("known_issue_usage must be an array with one entry per injected "
                      "known-issue record id (rule 8)")
        return
    seen: set[int] = set()
    for i, u in enumerate(usage):
        if not isinstance(u, dict):
            errors.append(f"known_issue_usage[{i}] must be an object")
            continue
        try:
            uid = int(u.get("id"))
        except (TypeError, ValueError):
            errors.append(f"known_issue_usage[{i}].id must be an integer record id, "
                          f"got {u.get('id')!r}")
            continue
        if uid not in ids:
            errors.append(f"known_issue_usage[{i}] references record #{uid}, which was "
                          f"not injected (injected ids: {sorted(ids)}); never invent ids")
            continue
        if uid in seen:
            errors.append(f"known_issue_usage[{i}] duplicates record #{uid}; "
                          f"one entry per id")
        seen.add(uid)
        if str(u.get("used", "")).strip().lower() not in KB_USAGE_STATES:
            errors.append(f"known_issue_usage[{i}].used must be one of "
                          f"{'/'.join(sorted(KB_USAGE_STATES))}, "
                          f"got {u.get('used')!r}")
        if not str(u.get("why", "")).strip():
            errors.append(f"known_issue_usage[{i}] needs a one-line why (how the record "
                          f"shaped — or did not shape — the diagnosis)")
    missing = sorted(ids - seen)
    if missing:
        errors.append(f"known_issue_usage is missing the injected record id(s) "
                      f"{missing}; every injected record needs exactly one entry")


def _tier_text(result: dict) -> str:
    """All three tiers' content as one lowercase blob (coverage matching)."""
    parts = []
    for tier in ("findings", "inconclusive_concerns", "dismissed_concerns"):
        items = result.get(tier)
        if isinstance(items, list):
            parts.append(json.dumps(items, ensure_ascii=False))
    return "\n".join(parts).lower()


def validate_analysis(result: dict, corpus_lines: list[str],
                      required_signals: dict[str, tuple[str, ...]] | None = None,
                      known_issue_ids: list | None = None
                      ) -> list[str]:
    """corpus = original log lines + collected scan/prefetch output lines.

    `required_signals` maps triage signal name -> keywords; every listed
    signal selected a suspicious segment and must be addressed in some tier
    (finding, inconclusive concern, or dismissal) — otherwise this feeds a
    targeted retry instead of trusting a silent omission.

    `known_issue_ids` are the record ids injected as external context (None =
    not tracked): every injected id must then carry exactly one auditable
    `known_issue_usage` entry, and no entry may reference an un-injected id.
    """
    errors: list[str] = []
    corpus = Corpus(corpus_lines)
    if not str(result.get("summary", "")).strip():
        errors.append("missing summary")
    if not isinstance(result.get("findings"), list):
        errors.append("findings must be an array (may be empty)")
    else:
        _check_evidences(result["findings"], "", "findings", corpus, errors)
        for i, f in enumerate(result["findings"]):
            if not isinstance(f, dict):
                continue
            if str(f.get("severity", "")).lower() not in SEVERITIES:
                errors.append(
                    f"findings[{i}] severity must be one of critical/high/medium/low, "
                    f"got {f.get('severity', '')!r}"
                )
            steps = [str(s).strip() for s in (f.get("next_steps") or []) if str(s).strip()]
            if not steps:
                errors.append(
                    f"findings[{i}] needs at least one concrete next_steps entry — a "
                    f"confirmed issue must come with an actionable fix/mitigation or a "
                    f"named follow-up; free-form prose in the summary is not enough"
                )
            _check_attribution(f, i, errors)
    if not isinstance(result.get("inconclusive_concerns"), list):
        errors.append("inconclusive_concerns must be an array (may be empty)")
    else:
        _check_evidences(result["inconclusive_concerns"], "verification_question",
                         "inconclusive_concerns", corpus, errors)
    for i, d in enumerate(result.get("dismissed_concerns") or []):
        if not isinstance(d, dict) or not _quote_exists(d.get("counter_evidence_quote", ""), corpus):
            errors.append(
                f"dismissed_concerns[{i}] must give counter_evidence_quote (a verbatim counter-quote "
                f"from the log); never dismiss without evidence — move it to inconclusive instead"
            )
    if required_signals:
        addressed = _tier_text(result)
        for name, keywords in required_signals.items():
            if not any(k in addressed for k in keywords):
                errors.append(
                    f"triage signal {name!r} selected a suspicious log segment, but "
                    f"no finding, inconclusive concern or dismissal addresses it; "
                    f"cover it explicitly (a dismissal needs a verbatim counter-quote)")
    _check_known_issue_usage(result, known_issue_ids, errors)
    return errors


def run_analysis(client, bundle: RawBundle, blocks_text: str, prefetch_text: str,
                 log_lines: list[str], source_text: str = "", retries: int = 1,
                 scan_text: str = "", make_stream=None,
                 history_text: str = "", facts_text: str = "",
                 issue_text: str = "", known_issues_text: str = "",
                 known_issue_ids: list | None = None,
                 memory_text: str = "",
                 matrix_text: str = "",
                 changes_text: str = "",
                 required_signals: dict[str, tuple[str, ...]] | None = None,
                 quiet: bool = False,
                 ) -> tuple[dict | None, str]:
    """First-pass analysis; on validation failure, feed the exact error list back
    for one retry (sashiko feedback-retry). log_lines doubles as the evidence
    corpus: pass log lines plus any collected scan/prefetch output lines so
    evidence quoted from collections is valid."""
    msgs = build_messages(bundle, blocks_text, prefetch_text, source_text, scan_text,
                          history_text=history_text, facts_text=facts_text,
                          issue_text=issue_text,
                          known_issues_text=known_issues_text,
                          memory_text=memory_text, matrix_text=matrix_text,
                          changes_text=changes_text)
    if not quiet:
        user_chars = sum(len(str(m.get("content", ""))) for m in msgs[1:])
        print(f"    request: {user_chars:,} chars total "
              f"({len(blocks_text):,} chars of suspicious log segments + "
              f"collected context) → three-tier routing: findings / open questions / dismissed",
              file=sys.stderr, flush=True)
    result, answer = None, ""
    errors: list[str] = ["output is not a valid JSON object"]
    for attempt in range(retries + 1):
        cb = (make_stream(f"three-tier analysis pass {attempt + 1}/{retries + 1}")
              if make_stream else None)
        started = time.monotonic()
        answer = client.chat(msgs, stream_cb=cb)
        elapsed = time.monotonic() - started
        result = parse_json_response(answer)
        errors = (validate_analysis(result, log_lines, required_signals,
                                    known_issue_ids)
                  if result is not None
                  else ["output is not a valid JSON object"])
        if not errors:
            if not quiet and isinstance(result, dict):
                print(f"    ✓ pass {attempt + 1} validated in {elapsed:.1f}s: "
                      f"{len(result.get('findings') or [])} finding(s), "
                      f"{len(result.get('inconclusive_concerns') or [])} open question(s), "
                      f"{len(result.get('dismissed_concerns') or [])} dismissed",
                      file=sys.stderr, flush=True)
            return result, answer
        if attempt < retries:
            if not quiet:
                reason = "; ".join(str(e) for e in errors[:3])
                print(f"    ✗ pass {attempt + 1} rejected ({elapsed:.1f}s) — "
                      f"validation failed: {reason[:220]} → retrying with feedback",
                      file=sys.stderr, flush=True)
            msgs += feedback_message(errors, answer)
    # the retry budget is exhausted and the answer still breaks the contract:
    # say so on the result instead of returning it as if it had passed
    if isinstance(result, dict):
        result["validation_errors"] = errors
    return result, answer


def _concern_text(c: dict) -> str:
    return " ".join(str(c.get(k, "")) for k in
                    ("title", "subsystem", "signal_reason", "hypothesis",
                     "verification_question", "concern_arguments", "dismissal_arguments"))


def deep_dive(client, executor, result: dict, log_lines: list[str],
              bundle: RawBundle, max_concerns: int = 5,
              extra_corpus: list[str] | None = None, make_stream=None,
              max_rounds: int = 2, quiet: bool = False) -> tuple[dict, list[str]]:
    """Returns (result, corpus). Per inconclusive concern: playbook collection
    (with sudo prompts) → verdict → if still inconclusive, a follow-up round
    routed by the model's stated gap → merged back into result.

    corpus = original log + all collected output, used for final evidence verification.
    All collection commands come from the whitelist playbooks; the model's
    verification_question/reason is only used to pick subsystems — commands
    proposed by the model are never executed directly (log-injection defense).
    """
    concerns = [c for c in (result.get("inconclusive_concerns") or []) if isinstance(c, dict)]
    corpus = list(log_lines) + (extra_corpus or [])
    outcome = {"confirmed": 0, "dismissed": 0, "inconclusive": 0, "skipped": 0, "rounds": 0}
    max_rounds = max(1, max_rounds)

    for c in concerns[:max_concerns]:
        seen_cmds: set[str] = set()
        collected_all: list = []
        rounds_log: list[dict] = []
        verdict = None
        used_rounds = 0
        for rnd in range(1, max_rounds + 1):
            text = _concern_text(c)
            if verdict is not None:
                # the previous verdict said what is missing; route the next
                # round by that stated gap (still only picks whitelisted subs)
                text += " " + str(verdict.get("reason", ""))
            if not quiet:
                title = " ".join(str(c.get("title", "")).split())[:60]
                print(f"    collecting for open question: {title} (round {rnd})",
                      file=sys.stderr, flush=True)
            evidences = run_deep(executor, text, exclude=seen_cmds)
            if not quiet:
                print(f"    collected {len(evidences)} command(s) for: {title}",
                      file=sys.stderr, flush=True)
            if rnd > 1 and not evidences:
                break
            used_rounds = rnd
            seen_cmds |= {e.cmd for e in evidences}
            collected_all.extend(evidences)
            for ev in evidences:
                corpus.extend(ev.output.splitlines())
            msgs = build_verdict_messages(c, collected_all, bundle)
            verdict, answer, errors = None, "", []
            for attempt in range(2):
                cb = make_stream(f"verdict: {c.get('title', '')[:40]}"
                                 + (f" (round {rnd})" if rnd > 1 else "")) if make_stream else None
                answer = client.chat(msgs, stream_cb=cb)
                verdict = parse_json_response(answer)
                errors = validate_verdict(verdict, corpus)
                if not errors:
                    break
                if attempt == 0:
                    if not quiet:
                        reason = "; ".join(str(e) for e in errors[:2])
                        print(f"    ✗ verdict rejected — validation failed: "
                              f"{reason[:200]} → retrying", file=sys.stderr, flush=True)
                    msgs += feedback_message(errors, answer)
            rounds_log.append({
                "round": rnd,
                "commands": [e.cmd for e in evidences],
                "verdict": (verdict or {}).get("verdict", "failed"),
                "errors": errors,
            })
            if errors:
                # a verdict that never passed validation is not a verdict: it is
                # never merged, however confident it sounds
                verdict = None
                break
            if verdict is not None and verdict.get("verdict") in ("confirmed", "dismissed"):
                break
            if verdict is None or verdict.get("verdict") != "inconclusive":
                break
        outcome["rounds"] += max(used_rounds, 1)
        if verdict is None or verdict.get("verdict") not in ("confirmed", "dismissed", "inconclusive"):
            outcome["skipped"] += 1
            last_errors = rounds_log[-1].get("errors") if rounds_log else []
            c["deep_dive"] = {"status": "failed", "rounds": rounds_log,
                              "reason": ("the verdict failed validation and was discarded: "
                                         + "; ".join(last_errors[:3])) if last_errors else "",
                              "collected": [e.as_dict() for e in collected_all]}
            continue

        verdict["collected"] = [e.as_dict() for e in collected_all]
        if rounds_log:
            verdict["rounds"] = rounds_log
        c["deep_dive"] = verdict
        v = verdict["verdict"]
        outcome[v] += 1
        if v == "confirmed":
            finding = {
                "title": c.get("title", ""),
                "subsystem": c.get("subsystem", ""),
                "severity": verdict.get("updated_severity", c.get("estimated_severity", "medium")),
                "severity_explanation": verdict.get("reason", ""),
                "root_cause_hypothesis": verdict.get("updated_root_cause", c.get("hypothesis", "")),
                "evidence": verdict.get("evidence") or c.get("evidence") or [],
                "causal_chain": c.get("signal_reason", ""),
                "next_steps": verdict.get("next_steps") or [],
                "deep_confirmed": True,
                "deep_dive": verdict,
            }
            result.setdefault("findings", []).append(finding)
        elif v == "dismissed":
            # validated above, so a dismissal always carries a verbatim quote
            evs = [e for e in (verdict.get("evidence") or []) if isinstance(e, dict)]
            result.setdefault("dismissed_concerns", []).append({
                "title": c.get("title", ""),
                "counter_evidence_quote": str(evs[0].get("quote", "")) if evs else "",
                "why_not_a_problem": verdict.get("reason", ""),
                "deep_dismissed": True,
                "deep_dive": verdict,
            })
        if v != "inconclusive":
            result["inconclusive_concerns"] = [x for x in result.get("inconclusive_concerns", [])
                                               if x is not c]

    result["deep_dive_summary"] = {"attempted": min(len(concerns), max_concerns), **outcome}
    return result, corpus


def validate_verdict(verdict: dict | None, corpus_lines: list[str]) -> list[str]:
    if verdict is None:
        return ["output is not a valid JSON object"]
    errors: list[str] = []
    if verdict.get("verdict") not in ("confirmed", "dismissed", "inconclusive"):
        errors.append('the verdict field must be one of "confirmed"/"dismissed"/"inconclusive"')
    corpus = Corpus(corpus_lines)
    evs = verdict.get("evidence") or []
    if verdict.get("verdict") in ("confirmed", "dismissed") and not evs:
        errors.append("confirmed/dismissed must provide evidence (verbatim quotes from the original log or collected output)")
    if verdict.get("verdict") == "confirmed":
        steps = [str(s).strip() for s in (verdict.get("next_steps") or []) if str(s).strip()]
        if not steps:
            errors.append("a confirmed verdict must include at least one actionable next_steps entry (fix/mitigation)")
        if str(verdict.get("updated_severity", "")).lower() not in SEVERITIES:
            errors.append("a confirmed verdict must set updated_severity to critical/high/medium/low")
    for j, ev in enumerate(evs):
        q = ev.get("quote", "") if isinstance(ev, dict) else ""
        if not _quote_exists(q, corpus):
            errors.append(
                f"evidence[{j}] quote was not found verbatim in the original log or collected output: {str(q)[:80]!r}"
            )
    return errors
