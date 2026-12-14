"""Kernel git history as known-issue knowledge (deterministic, offline).

The kernel source tree is the richest ground truth for "this failure -> this
root cause -> fixed by commit X, first released in vY". For every recent
bug-fix commit carrying a ``Fixes:`` trailer, distill one compact record:
subject (symptom/title), first description paragraph (root cause), fix commit
SHA, the first release containing it (``fix.upgrade_to``), plus any log-like
lines from the commit message as verbatim snippets/templates. No LLM, no
network — every stored field is verbatim from the commit.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .knownissues import KnownIssueStore, classify_text
from .srcmap import release_tag_map
from .templates import normalize_template, templates_from_lines

_DEFECT_RE = re.compile(
    r"\b(fix|fixes|fixed|bug|regression|revert|null|corrupt|deadlock|hang|hung|"
    r"timeout|leak|overflow|crash|oops|warn|race|stall|fail|error|panic|"
    r"use-after|uaf|double-free|out-of-bounds|refcount|underflow|fault)\b",
    re.IGNORECASE)
_FIXES_RE = re.compile(r"(?m)^Fixes:\s*([0-9a-f]{7,40})", re.IGNORECASE)
_SYZBOT_RE = re.compile(r"(?mi)^Reported-by:\s*syzbot", re.IGNORECASE)
_TRAILER_RE = re.compile(
    r"^(Fixes|Signed-off-by|Reviewed-by|Acked-by|Tested-by|Reported-by|"
    r"Reported-and-tested-by|Cc|Link|Closes|Co-developed-by|Suggested-by):",
    re.IGNORECASE)
_SKIP_SUBJECT_RE = re.compile(
    r"^(Merge |Revert |Documentation/|Documentation:|tools/|tools:|selftests/|"
    r"selftests:|scripts/|scripts:|dts/|dt-bindings:)")
_LOG_LINE_RE = re.compile(
    r"(KASAN|KCSAN|UBSAN|BUG:|WARNING:|Call Trace|Oops|general protection|"
    r"kernel:|\[\s*\d+\.\d+\]|I/O error|failed|timeout|corrupt|panic)",
    re.IGNORECASE)
_SEP_FIELD = "\x1f"
_SEP_RECORD = "\x1e"


def _git_log(tree: str, since: str) -> list[tuple[str, str, str, str]]:
    """Return [(sha, date, subject, body)] for non-merge commits with Fixes."""
    cmd = ["git", "-C", tree, "log", "--since", since, "--no-merges",
           "--grep=Fixes:", "--grep=^Reported-by: syzbot",
           f"--format=%H{_SEP_FIELD}%as{_SEP_FIELD}%s"
           f"{_SEP_FIELD}%b{_SEP_RECORD}"]
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=180)
    if proc.returncode != 0:
        raise ValueError(f"git log failed: {proc.stderr.strip()[:200]}")
    out: list[tuple[str, str, str, str]] = []
    for rec in proc.stdout.split(_SEP_RECORD):
        rec = rec.lstrip("\n")
        parts = rec.split(_SEP_FIELD)
        if len(parts) < 4:
            continue
        sha, date, subject, body = parts[0].strip(), parts[1].strip(), \
            parts[2].strip(), parts[3]
        if sha:
            out.append((sha, date, subject, body))
    return out


def _first_paragraph(body: str, limit: int = 400) -> str:
    para: list[str] = []
    for raw in body.splitlines():
        line = raw.strip()
        if not line:
            if para:
                break
            continue
        if _TRAILER_RE.match(line) or line.startswith(("diff --git ", "--- ", "+++ ")):
            if para:
                break
            continue
        para.append(line)
        if sum(len(x) for x in para) >= limit:
            break
    return " ".join(para)[:limit]


def _log_snippets(body: str, cap: int = 4) -> list[str]:
    out: list[str] = []
    for raw in body.splitlines():
        line = raw.strip()
        if not line or len(line) > 200 or not _LOG_LINE_RE.search(line):
            continue
        if not normalize_template(line):
            continue
        out.append(line)
        if len(out) >= cap:
            break
    return out


def distill_commit(sha: str, subject: str, body: str, tag: str,
                   date: str = "") -> dict:
    """Deterministic known-issue record fields for one fix commit."""
    root_cause = _first_paragraph(body) or subject
    fix = {"commit": sha}
    if tag:
        fix["upgrade_to"] = tag
    cls = classify_text(subject, body)
    snippets = _log_snippets(body)
    return {
        "title": subject,
        "root_cause": root_cause,
        "symptom": subject,
        "fix": fix,
        "classification": cls,
        "log_snippets": snippets,
        "templates": cls.templates or templates_from_lines(snippets, cap=8),
        "url": f"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/"
               f"linux.git/commit/?id={sha}",
        "source_date": date,
    }


def ingest_git_history(store: KnownIssueStore, tree: str | Path,
                       since: str = "2024-11-01", limit: int = 25000,
                       progress=None) -> dict:
    """Ingest fix commits from a kernel git tree; returns a summary dict."""
    tree = str(tree)
    commits = _git_log(tree, since)
    selected: list[tuple[str, str, str, str]] = []
    for sha, date, subject, body in commits:
        if not (_FIXES_RE.search(body) or _SYZBOT_RE.search(body)):
            continue
        if _SKIP_SUBJECT_RE.match(subject):
            continue
        if not _DEFECT_RE.search(subject + "\n" + body):
            continue
        selected.append((sha, date, subject, body))
        if limit and len(selected) >= limit:
            break
    shas = {c[0] for c in selected}
    tags = release_tag_map(tree, shas, since=since)
    new = updated = skipped = 0
    for i, (sha, date, subject, body) in enumerate(selected, 1):
        if i % 500 == 1:
            # small write transactions: a diagnosis or a background backfill
            # may be writing to the same store concurrently
            cm = store.batch()
            cm.__enter__()
        tag = tags.get(sha, "")
        rec = distill_commit(sha, subject, body, tag, date)
        created = store.upsert(
            source="git", source_id=sha, url=rec["url"],
            title=rec["title"], classification=rec["classification"],
            root_cause=rec["root_cause"], fix=rec["fix"],
            confidence=0.8, source_date=date, merge=False)
        row = store.get_by_source_id("git", sha)
        if row is None:
            skipped += 1
        elif row.get("extracted") == 0:
            store.set_extraction(
                row["id"], symptom=rec["symptom"],
                root_cause=rec["root_cause"], fix=rec["fix"],
                log_snippets=rec["log_snippets"], confidence=0.8,
                model="git-history")
            updated += 1
        if created:
            new += 1
        if progress and i % 2000 == 0:
            progress(f"  git-history: {i}/{len(selected)} commits ({new} new)")
        if i % 500 == 0 or i == len(selected):
            cm.__exit__(None, None, None)
    return {"commits_scanned": len(commits), "selected": len(selected),
            "new": new, "extracted": updated, "skipped": skipped,
            "tag_resolved": len(tags), "tree": tree}
