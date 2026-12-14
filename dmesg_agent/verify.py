"""Evidence verification: every log line the AI quotes must exist verbatim in the original log, to prevent hallucination."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

# strip leading bracketed prefixes such as [timestamp] / [drm]
_TS_RE = re.compile(r"^\s*(\[[^\]]*\]\s*)+")

# A quote may be a truncated fragment of a real line, but the fragment must come
# FROM the corpus. Containment is deliberately one-directional: the reverse
# direction ("a real line appears somewhere inside the quote") let a fabricated
# sentence pass as evidence whenever it embedded one real >=12-char line.
MIN_CONTAINMENT = 12


@dataclass
class VerifySummary:
    total: int = 0
    passed: int = 0
    line_mismatch: int = 0  # content found but the line number did not match
    commit_claims: int = 0
    commit_unverified: int = 0

    @property
    def rate(self) -> str:
        return f"{self.passed}/{self.total}"


# A commit hash the model asserts: 8-40 hex chars with at least one digit AND
# one letter (so a bare number or a plain word is not mistaken for a pointer),
# not part of a longer hex run.
_COMMIT_RE = re.compile(r"(?<![0-9a-zA-Z])[0-9a-fA-F]{8,40}(?![0-9a-zA-Z])")
_CLAIM_FIELDS = ("title", "root_cause_hypothesis", "severity_explanation",
                 "causal_chain")


def commit_claims(finding: dict) -> list[str]:
    """Commit-looking tokens the finding asserts in its prose or next_steps."""
    texts = [str(finding.get(k) or "") for k in _CLAIM_FIELDS]
    steps = finding.get("next_steps")
    if isinstance(steps, list):
        texts.extend(str(s) for s in steps)
    found: list[str] = []
    for text in texts:
        for token in _COMMIT_RE.findall(text):
            if any(c.isdigit() for c in token) and any(c.isalpha() for c in token) \
                    and token not in found:
                found.append(token)
    return found


try:
    from . import _fast as _fast_mod
except Exception:  # extension not built: pure-Python path still works
    _fast_mod = None


def normalize(line: str) -> str:
    if _fast_mod is not None and isinstance(line, str):
        fast = _fast_mod.normalize_log_line(line)
        if fast is not None:
            return fast
    line = _TS_RE.sub("", line)
    return " ".join(line.split()).casefold()


def _match(quote_norm: str, line_norm: str) -> bool:
    if not quote_norm or not line_norm:
        return False
    if quote_norm == line_norm:
        return True
    # the model may truncate a quote, so a long enough quote may be a fragment
    # of a real line — never the other way round
    return len(quote_norm) >= MIN_CONTAINMENT and quote_norm in line_norm


class Corpus:
    """Normalized corpus plus a joined view, so a quote may span consecutive lines."""

    def __init__(self, lines: list[str]):
        self.lines = [normalize(line) for line in lines]
        offsets: list[int] = []
        pos = 0
        for line in self.lines:
            offsets.append(pos)
            pos += len(line) + 1
        self._offsets = offsets
        self._joined = " ".join(self.lines)

    def __len__(self) -> int:
        return len(self.lines)

    def find(self, quote_norm: str, lo: int = 1, hi: int | None = None) -> int | None:
        """1-based number of the line the quote starts on, or None if absent."""
        if not quote_norm or not self.lines:
            return None
        lo = max(1, lo)
        hi = len(self.lines) if hi is None else min(hi, len(self.lines))
        for n in range(lo, hi + 1):
            if _match(quote_norm, self.lines[n - 1]):
                return n
        if len(quote_norm) < MIN_CONTAINMENT or lo > hi:
            return None
        # a quote may span consecutive lines (a two-line call trace, a message
        # and its continuation): search the joined view and map the offset back
        idx = self._joined.find(quote_norm, self._offsets[lo - 1])
        while idx != -1:
            n = bisect.bisect_right(self._offsets, idx)  # 1-based start line
            if n <= hi:
                return n
            idx = self._joined.find(quote_norm, idx + 1)
        return None


def _dicts(items) -> list[dict]:
    """The dict entries of a model-provided list (None/junk entries are dropped)."""
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, dict)]


def verify_result(result: dict, log_lines: list[str],
                  context_texts: list[str] | None = None) -> VerifySummary:
    """Mutates result in place: tags each evidence entry with verified / actual_line.

    `context_texts` is the non-evidence material also shown to the model
    (known issues, source correlation, facts). A commit hash a finding asserts
    must appear there or in the log; otherwise it is recorded as an unverified
    commit claim. A commit pointer is supplementary, so it is reported, not a
    reason to demote an otherwise well-evidenced finding.
    """
    summary = VerifySummary()
    corpus = Corpus(log_lines)
    context_blob = "\n".join(context_texts or []).casefold()
    for finding in _dicts(result.get("findings")):
        any_verified = False
        for ev in _dicts(finding.get("evidence")):
            summary.total += 1
            quote = normalize(str(ev.get("quote", "")))
            claimed = ev.get("line")
            found_at: int | None = None

            # first check a ±5 window around the claimed line number
            # (sashiko-style drift tolerance: small local models frequently
            # mis-count by a few lines; that is a line drift, not a mismatch)
            if claimed is not None:
                try:
                    claimed_no = int(claimed)
                    found_at = corpus.find(quote, claimed_no - 5, claimed_no + 5)
                except (TypeError, ValueError):
                    pass
            if found_at is None:
                found_at = corpus.find(quote)

            ev["verified"] = found_at is not None
            if found_at is not None:
                summary.passed += 1
                any_verified = True
                try:
                    if claimed is None or int(claimed) != found_at:
                        summary.line_mismatch += 1
                        ev["actual_line"] = found_at
                except (TypeError, ValueError):
                    ev["actual_line"] = found_at
        finding["evidence_verified"] = any_verified
        # A commit/version assertion is a factual claim like a quote; verify
        # it against what the model was shown instead of trusting it.
        claims = commit_claims(finding)
        if claims:
            summary.commit_claims += len(claims)
            missing = [c for c in claims
                       if c.casefold() not in corpus._joined
                       and c.casefold() not in context_blob]
            if missing:
                summary.commit_unverified += len(missing)
                finding["unverified_commits"] = missing

    for c in _dicts(result.get("inconclusive_concerns")):
        for ev in _dicts(c.get("evidence")):
            summary.total += 1
            found = corpus.find(normalize(str(ev.get("quote", ""))))
            ev["verified"] = found is not None
            if found is not None:
                summary.passed += 1

    for d in _dicts(result.get("dismissed_concerns")):
        summary.total += 1
        quote = normalize(str(d.get("counter_evidence_quote", "")))
        d["quote_verified"] = bool(quote) and corpus.find(quote) is not None
        if d["quote_verified"]:
            summary.passed += 1
    return summary


def _as_concern(item: dict, kind: str) -> dict:
    """Re-shape an unverified conclusion as an open question (never a verdict)."""
    if kind == "finding":
        reason = "demoted: none of the quoted evidence could be verified against the data"
    else:
        reason = "reverted: the dismissal had no verifiable counter-evidence quote"
    concern = {
        "title": item.get("title", ""),
        "subsystem": item.get("subsystem", ""),
        "estimated_severity": item.get("severity") or item.get("estimated_severity") or "medium",
        "signal_reason": reason,
        "hypothesis": item.get("root_cause_hypothesis") or item.get("hypothesis", ""),
        "verification_question": ("re-quote the supporting lines verbatim from the data, "
                                  "or collect the data that proves this"),
        "evidence": item.get("evidence") or [],
        "unverified": kind,
    }
    if item.get("deep_dive"):
        concern["deep_dive"] = item["deep_dive"]
    return concern


def enforce_verification(result: dict) -> dict:
    """Give verification teeth: an unverified conclusion is not a conclusion.

    A finding whose evidence could not be verified moves out of the confirmed
    tier into inconclusive_concerns; a dismissal without a verifiable
    counter-quote moves back to inconclusive_concerns. Returns the counts and
    records them under result["verification"].
    """
    demoted = [f for f in _dicts(result.get("findings"))
               if f.get("evidence_verified") is False]
    reverted = [d for d in _dicts(result.get("dismissed_concerns"))
                if d.get("quote_verified") is False]
    if demoted:
        result["findings"] = [f for f in result.get("findings") or []
                              if not (isinstance(f, dict) and f.get("evidence_verified") is False)]
        concerns = result.get("inconclusive_concerns")
        if not isinstance(concerns, list):
            concerns = result["inconclusive_concerns"] = []
        concerns.extend(_as_concern(f, "finding") for f in demoted)
    if reverted:
        result["dismissed_concerns"] = [d for d in result.get("dismissed_concerns") or []
                                        if not (isinstance(d, dict)
                                                and d.get("quote_verified") is False)]
        concerns = result.get("inconclusive_concerns")
        if not isinstance(concerns, list):
            concerns = result["inconclusive_concerns"] = []
        concerns.extend(_as_concern(d, "dismissal") for d in reverted)
    enforcement = {"demoted_findings": len(demoted), "reverted_dismissals": len(reverted)}
    result["verification"] = enforcement
    return enforcement
