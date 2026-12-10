"""Command plugin `dmesg-agent learn`: ingest community issues into the
known-issue store, distilled by the shared tokenize→classify→fingerprint rules.

Stage 1 source: local mbox files (lore.kernel.org / public-inbox). Incremental
ingestion is idempotent (seen-ids + the store's (source, source_id) unique key);
`--since` gates by the mail Date header.
"""

from __future__ import annotations

import argparse
import calendar
import email
import gzip
import heapq
import json
import mailbox
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime, timezone
from email.header import decode_header, make_header
from pathlib import Path

from .. import __version__
from ..config import load_config, load_known_issue_config
from ..extractor import compact_message, extract_issue
from ..ingest_catalog import (
    CATALOG,
    DEFAULT_FEDORA_BASE,
    DEFAULT_TRACKER_BASE,
    resolve_ids,
    selected_entries,
)
from ..knownissues import (
    Classification,
    KnownIssueStore,
    classify_text,
    default_store_path,
    is_noise_issue,
)
from ..knownissues import series_key as series_key_for
from ..llm import Client
from ..providers import provider_choices
from ..redhat_docs import RHEL_VERSIONS, RedHatDocsError, load_rhel_docs
from ..source_fetch import fetch_source
from ..trackers import fetch_bugzilla, fetch_gitlab, fetch_launchpad
from . import register

LORE_UA = f"dmesg-agent/{__version__} (+Kean Ren <renhai2.k@gmail.com>)"
LORE_SEARCH_URL = "https://lore.kernel.org/all/?{query}&x=m"
_AUTO_PROBE_MB = 12  # first year-window attempt; split by month if exceeded


def _lore_request(query: str, full_threads: bool = False):
    """Build the POST request for lore's search-mbox form.

    lore ignores x=m on GETs and serves the mbox from a POST button; no
    message-id is needed to download all search results.
    """
    url = LORE_SEARCH_URL.format(query=urllib.parse.urlencode({"q": query}))
    form = {"x": "full threads"} if full_threads else {"z": "results only"}
    data = urllib.parse.urlencode(form).encode()
    headers = {
        "User-Agent": LORE_UA,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/gzip, application/mbox, */*",
    }
    return url, data, headers


def fetch_lore_search(query: str, full_threads: bool = False,
                      max_mb: int = 128, timeout: int = 120,
                      progress=None, keep_partial: bool = False
                      ) -> tuple[str, bool]:
    """POST a lore search, stream the mbox, return (path, truncated).

    ``progress(bytes_so_far)`` is called after each chunk so a long download is
    visible. The caller removes the file. HTML responses (lore sometimes serves
    its search page instead of the mbox) are rejected after the first chunk.

    Over ``max_mb``: by default raise (the query needs narrowing). With
    ``keep_partial``, stop at the cap and return the partial mbox with
    ``truncated=True`` instead. lore returns search results newest-first, so
    a truncated download already carries the newest messages of the window —
    that data is ingested, and the caller only re-fetches the months the
    probe did not reach. No probe byte is spent twice.
    """
    url, data, headers = _lore_request(query, full_threads)
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    cap = max(1, max_mb) * 1024 * 1024
    fd, tmp_path = tempfile.mkstemp(suffix=".mbox")
    os.close(fd)
    total = 0
    truncated = False
    decomp = None
    checked = False
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ctype = ""
            try:
                ctype = (resp.headers.get("Content-Type") or "").lower()
            except Exception:
                pass
            if "text/html" in ctype:
                raise ValueError("lore returned an HTML page instead of mbox "
                                 "(narrow the query or retry)")
            with open(tmp_path, "wb") as out:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    if not checked:
                        checked = True
                        head = chunk[:512].lstrip().lower()
                        if (head.startswith(b"<html")
                                or head.startswith(b"<!doctype html")):
                            raise ValueError(
                                "lore returned an HTML page instead of "
                                "mbox (narrow the query or retry)")
                        if chunk[:2] == b"\x1f\x8b":
                            # lore streams GZIPPED mboxes: a byte-truncated
                            # gzip is undecodable, so inflate while
                            # downloading and cap on decompressed mbox bytes
                            # — then a cut-off prefix is a valid mbox prefix.
                            decomp = zlib.decompressobj(zlib.MAX_WBITS | 16)
                    payload = decomp.decompress(chunk) if decomp else chunk
                    if total + len(payload) > cap:
                        if not keep_partial:
                            raise ValueError(
                                f"lore search mbox exceeds {max_mb} MB — narrow the query "
                                f"or raise --max-download-mb")
                        # Keep the prefix up to the cap; the chunk crossing
                        # it is dropped mid-message.
                        payload = payload[:cap - total]
                        truncated = True
                    if payload:
                        total += len(payload)
                        out.write(payload)
                        if progress:
                            progress(total)
                    if truncated:
                        break
    except urllib.error.HTTPError as e:
        Path(tmp_path).unlink(missing_ok=True)
        raise ValueError(f"lore search failed: HTTP {e.code}") from e
    except urllib.error.URLError as e:
        Path(tmp_path).unlink(missing_ok=True)
        raise ValueError(f"lore search failed: {e.reason}") from e
    except Exception:
        Path(tmp_path).unlink(missing_ok=True)
        raise
    if total == 0:
        Path(tmp_path).unlink(missing_ok=True)
        raise ValueError("lore search returned an empty response")
    return tmp_path, truncated


# --------------------------------------------------------------- lore adapter

def _message_body(msg) -> str:
    try:
        if msg.is_multipart():
            parts = []
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    payload = part.get_payload(decode=True)
                    if payload:
                        parts.append(payload.decode("utf-8", errors="replace"))
            return "\n".join(parts)
        payload = msg.get_payload(decode=True)
        return payload.decode("utf-8", errors="replace") if payload else ""
    except Exception:
        return ""


def _mail_date(msg) -> datetime | None:
    raw = msg.get("Date") or ""
    try:
        return email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None


def _decode_subject(value: str) -> str:
    """Decode RFC2047 subjects (e.g. =?utf-8?q?...?=) so CI/patches are readable."""
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value))).strip()
    except Exception:
        return value.strip()


def _is_html(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(512).lstrip().lower()
    except OSError:
        return False
    return head.startswith(b"<!doctype html") or head.startswith(b"<html")


def iter_mbox(path: str, source: str = "lore") -> list[dict]:
    """Parse an mbox (mboxrd/mboxo, plain or .gz) into issue dicts.

    Raises ValueError for HTML pages / non-mbox files instead of silently
    returning zero records (a common mistake: lore's search mbox needs
    ``&r&x=m``; plain ``&x=m`` returns the HTML page).
    """
    parse_path = path
    tmp_path: str | None = None
    try:
        with open(path, "rb") as f:
            magic = f.read(2)
        if magic == b"\x1f\x8b":  # gzip-compressed mbox (.mbox.gz)
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".mbox")
            tmp_path = tmp.name
            tmp.close()
            with gzip.open(path, "rb") as src, open(tmp_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
            parse_path = tmp_path
        elif _is_html(path):
            raise ValueError(
                "looks like an HTML page, not an mbox — use lore's "
                "'download mbox.gz' button (a POST form), or a thread URL "
                "ending in /t.mbox.gz")
        issues: list[dict] = []
        mbox = mailbox.mbox(parse_path, create=False)
        try:
            for msg in mbox:
                mid = (msg.get("Message-ID") or "").strip().strip("<>")
                subject = _decode_subject(msg.get("Subject") or "")
                if not mid:
                    continue
                date = _mail_date(msg)
                issues.append({
                    "source": source,
                    "source_id": mid,
                    "url": f"https://lore.kernel.org/all/{mid}/",
                    "title": subject,
                    "body": _message_body(msg),
                    "date": date.isoformat() if date else "",
                })
        finally:
            mbox.close()
        if not issues:
            raise ValueError("no messages parsed — is this an mbox file?")
        return issues
    except OSError as e:
        raise ValueError(f"cannot read mbox: {e}") from e
    finally:
        if tmp_path:
            Path(tmp_path).unlink(missing_ok=True)


# ------------------------------------------------------------------- command

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dmesg-agent learn",
        description="ingest community issues into the known-issue store")
    p.add_argument("--mbox", metavar="PATH", action="append", default=[],
                   help="lore.kernel.org / public-inbox mbox file (repeatable)")
    p.add_argument("--lore-search", metavar="QUERY", action="append", default=[],
                   help="search lore.kernel.org and download the matching mbox "
                        "(POST form; no message-id needed; repeatable)")
    p.add_argument("--full-threads", action="store_true",
                   help="with --lore-search, download full threads instead of results only")
    p.add_argument("--tracker-query", metavar="QUERY",
                   help="query for the REST trackers (--bugzilla/--launchpad/--gitlab)")
    p.add_argument("--bugzilla", metavar="BASE", action="append", default=[],
                   help="Bugzilla base URL, e.g. https://bugzilla.kernel.org or "
                        "https://bugzilla.redhat.com (repeatable)")
    p.add_argument("--launchpad", action="store_true",
                   help="search Launchpad bugs")
    p.add_argument("--gitlab", metavar="PROJECT_URL", action="append", default=[],
                   help="GitLab project URL, e.g. https://gitlab.gnome.org/GNOME/mutter "
                        "(repeatable)")
    p.add_argument("--tracker-limit", type=int, default=25,
                   help="max issues per tracker source (default 25)")
    p.add_argument("--gitlab-token", default=None,
                   help="GitLab token for private projects (or GITLAB_TOKEN)")
    p.add_argument("--auto", action="store_true",
                   help="run the built-in catalog (the default when no other "
                        "source is given)")
    p.add_argument("--auto-max-mb", "--max-mb", dest="auto_max_mb", type=int,
                   default=512, metavar="MB",
                   help="total lore download budget per pass "
                        "(0 = unlimited; default 512)")
    p.add_argument("--auto-max-queries", "--max-queries",
                   dest="auto_max_queries", type=int, default=0, metavar="N",
                   help="max catalog entries per pass (0 = all)")
    p.add_argument("--auto-only", "--only", dest="auto_only", metavar="ID",
                   action="append", default=[],
                   help="run catalog entries whose id matches this "
                        "prefix/substring (repeatable)")
    p.add_argument("--auto-since-year", "--since-year", dest="auto_since_year",
                   type=int, default=None, metavar="YYYY",
                   help="ingest per-year lore windows from YYYY to the current "
                        "year, newest first (default: the last two years)")
    p.add_argument("--list", action="store_true",
                   help="list the built-in catalog entries and exit")
    p.add_argument("--prune", action="store_true",
                   help="bound the store now: evict the least valuable "
                        "records past the configured cap, then exit")
    p.add_argument("--prune-dry", action="store_true",
                   help="show what --prune would evict without changing "
                        "the store")
    p.add_argument("--refresh", action="store_true",
                   help="re-check work items even if recently completed")
    p.add_argument("--refresh-days", type=int, default=30, metavar="N",
                   help="re-check completed work items older than N days "
                        "(default 30; --refresh forces 0)")
    p.add_argument("--redhat", metavar="VERSION", action="append", default=[],
                   help="ingest RHEL known/fixed issues for MAJOR.MINOR, "
                        "e.g. 10.3 (repeatable)")
    p.add_argument("--redhat-all", action="store_true",
                   help=f"ingest all supported RHEL versions "
                        f"({', '.join(RHEL_VERSIONS)})")
    p.add_argument("--redhat-html", metavar="DIR",
                   help="parse browser-saved RHEL pages from DIR "
                        "(VERSION-known.html / VERSION-fixed.html)")
    p.add_argument("--max-download-mb", type=int, default=128,
                   help="cap for one lore search mbox (default 128 MB)")
    p.add_argument("--source", default="lore", help="source label (default: lore)")
    p.add_argument("--extract", action="store_true",
                   help="LLM-extract symptom/root_cause/fix/log_snippets for new records")
    p.add_argument("--max-extract", type=int, default=25, metavar="N",
                   help="max LLM extractions per run (0 = all; default 25)")
    p.add_argument("--reextract", action="store_true",
                   help="backfill: re-fetch the source of never-extracted records "
                        "and LLM-extract them (resumable). High-value patch/Fixes "
                        "rows by default; --reextract-all widens to every unextracted row")
    p.add_argument("--reextract-all", action="store_true",
                   help="with --reextract: include low-value rows, not just patch/Fixes")
    p.add_argument("--reextract-delay", type=float, default=1.0, metavar="SEC",
                   help="pause between source re-fetches to rate-limit lore (default 1.0)")
    p.add_argument("--provider", choices=provider_choices(),
                   help="LLM provider preset for extraction")
    p.add_argument("--base-url", help="LLM base URL for extraction")
    p.add_argument("--model", help="LLM model for extraction")
    p.add_argument("--api-key", help="LLM API key for extraction")
    p.add_argument("--db", default=None, help="known-issues DB path (default: XDG data dir)")
    p.add_argument("--since", default=None,
                   help="skip mail older than this ISO date (e.g. 2024-01-01)")
    p.add_argument("--limit", type=int, default=0, help="max new issues to ingest (0 = all)")
    p.add_argument("--loop", action="store_true",
                   help="keep re-scanning mboxes (cron-less continuous update)")
    p.add_argument("--interval", type=int, default=3600,
                   help="seconds between --loop scans (default 3600)")
    p.add_argument("--verbose", action="store_true", help="log each classified issue")
    return p


_AUTO_YEARS_BACK = 2  # default lore window: this year + the previous one


def _auto_years(args) -> range:
    """Years for --auto lore windows, newest first (last two by default)."""
    end = datetime.now().year
    raw = getattr(args, "auto_since_year", None)
    start = end - _AUTO_YEARS_BACK + 1 if raw is None else int(raw)
    start = min(start, end)
    return range(end, start - 1, -1)


_EXTRACT_QUEUE_MAX = 2_000
_MAX_CLASSIFY_BODY = 20_000  # same budget the diagnosis-side classifier gets
_EXTRACT_DISABLE_AFTER = 3   # consecutive LLM failures before giving up
_QUERY_STOPWORDS = {"the", "and", "for", "with", "from", "when", "this",
                    "that", "into", "over", "under", "error", "failed",
                    "failure", "issue", "problems"}


def _relevance_terms(query: str) -> set[str]:
    """Key terms of a catalog query, used to keep extraction on-topic."""
    return {word for word in re.findall(r"[a-z0-9_]{3,}", (query or "").lower())
            if word not in _QUERY_STOPWORDS}


def _issue_month(issue: dict, year: int) -> int | None:
    """Month of an issue's date if it falls in the probed year window."""
    try:
        stamp = datetime.fromisoformat(str(issue.get("date") or ""))
    except (TypeError, ValueError):
        return None
    return stamp.month if stamp.year == year else None


def _extract_row(store, row: dict, title: str, body: str, client, args,
                 state: dict) -> None:
    """LLM-extract one already-resolved known-issue row."""
    if state["disabled"]:
        return
    if args.max_extract and state["attempts"] >= args.max_extract:
        return
    state["attempts"] += 1
    print(f"  extracting: {title[:70]}", file=sys.stderr, flush=True)
    try:
        data = extract_issue(client, title, body)
    except Exception as e:  # a single flaky call must not kill the pass
        print(f"warning: extraction failed ({type(e).__name__}: {e}); "
              f"continuing without extraction", file=sys.stderr)
        state["consec"] = state.get("consec", 0) + 1
        if state["consec"] >= _EXTRACT_DISABLE_AFTER:
            print(f"warning: {_EXTRACT_DISABLE_AFTER} consecutive extraction "
                  f"failures; disabling further extraction this run",
                  file=sys.stderr)
            state["disabled"] = True
        return
    state["consec"] = 0
    if not data:
        print(f"warning: extraction returned unusable JSON for "
              f"{title[:60]!r}", file=sys.stderr)
        return
    # Keep the deterministic issue-number pointer even when the extractor
    # returns a different (or empty) fix.
    fix = dict(data.get("fix") or {})
    for key in ("bug", "url"):
        if (row.get("fix") or {}).get(key) and not fix.get(key):
            fix[key] = row["fix"][key]
    store.set_extraction(
        row["id"], symptom=data.get("symptom", ""),
        root_cause=data.get("root_cause", ""), fix=fix,
        log_snippets=data.get("log_snippets") or [],
        confidence=data.get("confidence", 0.0),
        model=getattr(client, "last_model", None) or "")
    state["extracted"] += 1
    if args.verbose:
        dropped = data.get("_dropped_snippets", 0)
        bad_fix = data.get("_dropped_fix_commit", 0)
        extra = ""
        if dropped:
            extra += f", {dropped} snippet(s) dropped as non-verbatim"
        if bad_fix:
            extra += f", {bad_fix} unverified fix pointer(s) dropped"
        print(f"  extracted: {data.get('root_cause', '')[:90]}{extra}",
              file=sys.stderr)


def _maybe_extract(store, issue: dict, client, args, state: dict) -> None:
    """Inline extraction path (explicit sources, or no deferral)."""
    if client is None or state["disabled"]:
        return
    key = series_key_for(issue["title"])
    row = (store.get_by_source_id(issue["source"], issue["source_id"])
           or store.get_by_series_key(key))
    if row is None or row.get("extracted"):
        return
    _extract_row(store, row, issue["title"], issue["body"], client, args, state)


def _extract_queue_limit(args) -> int:
    if not args.max_extract:
        return _EXTRACT_QUEUE_MAX
    # Keep a margin above the cap so failed/unusable extractions can be
    # backfilled from the next-best candidates.
    return max(1, min(_EXTRACT_QUEUE_MAX, args.max_extract * 2))


def _queue_extraction(store, issue: dict, cls, pending: list,
                      queued_rows: set[int], limit: int) -> None:
    """Score a candidate and keep only the current top-K in a min-heap."""
    key = series_key_for(issue["title"])
    row = (store.get_by_source_id(issue["source"], issue["source_id"])
           or store.get_by_series_key(key))
    if row is None or row.get("extracted") or row["id"] in queued_rows:
        return
    queued_rows.add(row["id"])
    try:
        recency = datetime.fromisoformat(str(issue.get("date") or "")).timestamp()
    except (TypeError, ValueError):
        recency = 0.0
    item = {
        "row_id": row["id"],
        "title": issue["title"],
        "body": compact_message(issue["title"], issue["body"]),
    }
    _offer_extraction(pending, limit,
                      (_extract_score(issue, cls), recency,
                       len(queued_rows), item))


def _flush_extractions(store, pending: list, client, args,
                       state: dict) -> None:
    """Extract the top-K candidates in global score order, under the cap."""
    if client is None or not pending:
        return
    entries = sorted(pending, key=lambda entry: (entry[0], entry[1], entry[2]),
                     reverse=True)
    print(f"distillation phase: {len(entries)} queued candidate(s), "
          f"cap {args.max_extract or '∞'}", file=sys.stderr, flush=True)
    for _score, _recency, _seq, item in entries:
        if state["disabled"]:
            break
        if args.max_extract and state["attempts"] >= args.max_extract:
            break
        row = store.get(item["row_id"])
        if row is None or row.get("extracted"):
            continue
        _extract_row(store, row, item["title"], item["body"], client, args, state)


_FIXES_RE = re.compile(r"(?m)^\s*Fixes:\s*\S+", re.I)
_COMMIT_RE = re.compile(r"\bcommit [0-9a-f]{7,40}\b", re.I)
_FIXED_BUG_RE = re.compile(r"(?im)^\s*Status:[^\n]*\bFIXED\b")


def _extract_score(issue: dict, cls=None) -> float:
    """Deterministic value of a candidate for the scarce extraction budget.

    Base tier: explicit Fixes:/commit pointer (100) > fixed tracker bug (80)
    > patch (70) > other tracker report (40) > chatter (10). Bonuses: a
    concrete log line (+8), device/error codes (+4 each), recency (up to +10).
    The score only ranks; it is never shown as a probability.
    """
    title = str(issue.get("title") or "")
    text = f"{title}\n{issue.get('body') or ''}"
    if _FIXES_RE.search(text) or _COMMIT_RE.search(text):
        score = 100.0
    elif _FIXED_BUG_RE.search(text):
        score = 80.0
    elif title.lower().lstrip().startswith(("[patch", "re: [patch")):
        score = 70.0
    elif issue.get("source", "").startswith(("bugzilla:", "gitlab:")) \
            or issue.get("source") == "launchpad":
        score = 40.0
    else:
        score = 10.0
    if cls is not None:
        if getattr(cls, "has_log", False):
            score += 8
        core = getattr(cls, "core", None) or {}
        if core.get("dev"):
            score += 4
        if core.get("codes"):
            score += 4
    try:
        year = datetime.fromisoformat(str(issue.get("date") or "")).year
        age = max(0, datetime.now(timezone.utc).year - year)
        score += max(0.0, 10.0 - 2.0 * age)
    except (TypeError, ValueError):
        pass
    return score


def _offer_extraction(heap: list, limit: int, entry: tuple) -> None:
    """Keep the best `limit` candidates in a min-heap keyed by score/recency."""
    if len(heap) < limit:
        heapq.heappush(heap, entry)
    elif entry > heap[0]:
        heapq.heapreplace(heap, entry)


def _reextract_value_tier(title: str) -> int:
    """Title-only value rank for backfill ordering (the body is not fetched
    yet): a Fixes:/commit pointer first, then a patch series, then the rest.
    Mirrors the base tiers of `_extract_score` so a --max-extract cap keeps the
    most distillable rows first."""
    t = (title or "").lower()
    if "fixes:" in t:
        return 0
    if "[patch" in t:
        return 1
    return 2


def _reextract_backfill(store: KnownIssueStore, client: Client, args,
                        state: dict) -> int:
    """Re-fetch the source of never-extracted records and LLM-distill them.

    The store keeps compact index data, not source bodies, so a row ingested
    without --extract can only be distilled by re-fetching its source (a lore
    thread by message-id, a tracker bug by id). By default the high-value
    subset (patch series / Fixes: pointers) is backfilled; --reextract-all
    widens to every unextracted row. Resumable: set_extraction flips
    extracted=1, so a rerun skips finished rows and retries only the rest. One
    lore thread download is cached per run to serve every message-id it carries.
    """
    rows = store.list(limit=1 << 30)
    unextracted = [r for r in rows if r.get("extracted") == 0]
    candidates = (unextracted if args.reextract_all else
                  [r for r in unextracted
                   if _reextract_value_tier(r.get("title", "")) < 2])
    candidates.sort(key=lambda r: (_reextract_value_tier(r.get("title", "")),
                                   r.get("id", 0)))
    total = len(candidates)
    cap = args.max_extract or 0
    scope = "all unextracted" if args.reextract_all else "high-value (patch/Fixes)"
    print(f"reextract: {total} never-extracted {scope} candidate(s) "
          f"of {len(unextracted)} unextracted"
          f"{f', cap {cap}' if cap else ''}", file=sys.stderr, flush=True)
    if not total:
        print("reextract: nothing to do — every record is already extracted",
              file=sys.stderr)
        return 0
    fetched = distilled = refetch_failed = fetch_consec = 0
    cache: dict = {}
    for i, row in enumerate(candidates, 1):
        if cap and state["attempts"] >= cap:
            print(f"reextract: --max-extract {cap} reached; "
                  f"{total - i + 1} candidate(s) remain for the next run",
                  file=sys.stderr, flush=True)
            break
        if state["disabled"]:
            print("reextract: extraction disabled after consecutive failures — "
                  "stop and check the endpoint, then rerun to resume",
                  file=sys.stderr, flush=True)
            break
        got = fetch_source(row, cache)
        if got is None:
            refetch_failed += 1
            fetch_consec += 1
            if args.verbose:
                print(f"  [{i}/{total}] refetch failed (source gone?): "
                      f"{(row.get('title') or '')[:60]}", file=sys.stderr,
                      flush=True)
            if fetch_consec >= 10:
                # a dead/slow source must not make this spin through every
                # candidate on a 30s timeout each — stop and let a rerun resume
                print(f"reextract: {fetch_consec} consecutive source re-fetches "
                      f"failed — source unreachable? stopping; rerun later "
                      f"(resumable) once it is back", file=sys.stderr, flush=True)
                break
            time.sleep(args.reextract_delay)
            continue
        fetched += 1
        fetch_consec = 0
        title, body = got
        before = state["extracted"]
        _extract_row(store, row, title, body, client, args, state)
        if state["extracted"] > before:
            distilled += 1
        time.sleep(args.reextract_delay)
    allrows = store.list(limit=1 << 30)
    with_rc = sum(1 for r in allrows if (r.get("root_cause") or "").strip())
    print(f"reextract: done — {distilled}/{fetched} fetched record(s) distilled, "
          f"{refetch_failed} refetch failure(s); root_cause coverage now "
          f"{with_rc}/{len(allrows)} ({with_rc * 100 // max(1, len(allrows))}%). "
          f"Rerun (resumable) to backfill more.", file=sys.stderr, flush=True)
    return 0


def _apply_distilled(store: KnownIssueStore, issue: dict) -> None:
    """Cache an already-distilled doc record (title + summary + anchor URL).

    RHEL doc issues arrive distilled; that is the whole point of the source,
    so pay the store write instead of the extractor — on first insert AND on
    every re-crawl re-encounter.
    """
    row = store.get_by_source_id(issue["source"], issue["source_id"])
    if row is not None and not row.get("extracted"):
        store.set_extraction(
            row["id"], symptom=issue.get("symptom", ""),
            root_cause=issue.get("root_cause", ""),
            fix=issue.get("fix") or {}, log_snippets=[],
            confidence=float(issue.get("confidence", 0.5)),
            model="redhat-docs")


def _ingest(store: KnownIssueStore, issues: list[dict], args,
            seen: set[tuple[str, str]],
            client=None, state: dict | None = None,
            pending_extractions: list | None = None,
            queued_rows: set[int] | None = None,
            extract_queue_limit: int = _EXTRACT_QUEUE_MAX,
            relevant_terms: set[str] | None = None) -> dict:
    since = datetime.fromisoformat(args.since) if args.since else None
    state = state or {"extracted": 0, "attempts": 0, "disabled": False}
    queued_rows = queued_rows if queued_rows is not None else set()
    new = dedup = filtered = 0

    def _revisit(issue: dict) -> None:
        """A message already in the store: skip classification entirely."""
        if issue.get("distilled"):
            _apply_distilled(store, issue)
        elif pending_extractions is not None and client is not None:
            _queue_extraction(store, issue, None, pending_extractions,
                              queued_rows, extract_queue_limit)
        else:
            _maybe_extract(store, issue, client, args, state)

    # Pass 1 — cheap filters first (id is keyed by (source, source_id), so
    # tracker ids from different servers never collide), then classify the
    # survivors exactly once. Pass 2 — spend the scarce --limit / extraction
    # budget on the highest-value messages first (Fixes:/patches/fix threads).
    to_process: list[tuple[dict, Classification]] = []
    for issue in issues:
        if since and issue["date"]:
            try:
                if datetime.fromisoformat(issue["date"]) < since:
                    continue
            except ValueError:
                pass
        key = (issue["source"], issue["source_id"])
        if key in seen:
            _revisit(issue)
            continue
        seen.add(key)
        if store.exists(issue["source"], issue["source_id"]):
            dedup += 1
            _revisit(issue)
            continue
        if relevant_terms:
            title_lower = str(issue.get("title") or "").lower()
            if not any(term in title_lower for term in relevant_terms):
                filtered += 1
                if args.verbose:
                    print(f"  skip off-topic: {issue['title'][:70]}")
                continue
        body = (issue.get("body") or "")[:_MAX_CLASSIFY_BODY]
        cls = classify_text(issue["title"], body)
        if not issue.get("keep") and is_noise_issue(issue["title"], body, cls):
            filtered += 1
            if args.verbose:
                print(f"  skip noise: {issue['title'][:70]}")
            continue
        to_process.append((issue, cls))

    for issue, cls in sorted(to_process,
                             key=lambda ic: _extract_score(ic[0], ic[1]),
                             reverse=True):
        if args.limit and new >= args.limit:
            break
        # Tracker issues already have a lookup pointer: the bug/issue number.
        # The store keeps that pointer, not the comment text.
        fix = {}
        if issue["source"].startswith(("bugzilla:", "gitlab:")) \
                or issue["source"] == "launchpad":
            fix["bug"] = str(issue["source_id"])
        status = issue.get("status") or (
            "fixed" if _FIXED_BUG_RE.search(issue.get("body") or "")
            else "unknown")
        series_key = ("" if issue.get("keep")
                      else series_key_for(issue["title"]))
        created = store.upsert(
            source=issue["source"], source_id=issue["source_id"], url=issue["url"],
            title=issue["title"], classification=cls,
            fix=fix, series_key=series_key,
            source_date=issue.get("date", ""), status=status,
            version_tag=issue.get("version_tag", ""))
        if issue.get("distilled"):
            _apply_distilled(store, issue)
        new += 1 if created else 0
        dedup += 0 if created else 1
        if pending_extractions is not None and client is not None:
            _queue_extraction(store, issue, cls, pending_extractions,
                              queued_rows, extract_queue_limit)
        else:
            _maybe_extract(store, issue, client, args, state)
        if args.verbose:
            print(f"  [{cls.subsystem}/{cls.fault_class}] {issue['title'][:70]}")
    return {"new": new, "dedup": dedup, "filtered": filtered}


def _print_prune_report(report: dict, dry: bool = False) -> None:
    if not report.get("cap"):
        print("prune: store cap disabled (known_issues.max_records = 0)",
              file=sys.stderr)
        return
    verb = "would evict" if dry else "evicted"
    print(f"prune: {report['total_before']} record(s), cap {report['cap']} "
          f"→ {verb} {report['evicted']}; {report['total_after']} remain "
          f"(versioned/fixed/applied records and records ingested within the "
          f"grace window are never evicted)", file=sys.stderr)
    if report.get("note"):
        print(f"prune: {report['note']}", file=sys.stderr)


def _auto_prune(store: KnownIssueStore) -> None:
    """Bound the store after ingest (config max_records; 0 = disabled)."""
    try:
        cfg = load_known_issue_config()
        report = store.prune(int(cfg["max_records"]),
                             int(cfg["prune_protect_days"]))
        if report["evicted"]:
            _print_prune_report(report)
    except Exception as e:
        print(f"warning: prune failed ({e})", file=sys.stderr)


@register("command", order=20,
          description="ingest community issues (lore mbox) into the known-issue store")
def learn(argv: list[str]) -> int:
    """Problem distillation and ingestion entry point (see `distill`)."""
    args = build_parser().parse_args(argv)
    if args.list:
        print(f"{'id':<22} {'subsystem':<10} query")
        for entry in CATALOG:
            query = entry.get("lore") or entry.get("bugzilla") or ""
            extra = (f"  | bugzilla: {entry['bugzilla']}"
                     if entry.get("lore") and entry.get("bugzilla") else "")
            print(f"{entry['id']:<22} {entry['subsystem']:<10} {query}{extra}")
        return 0
    trackers_requested = bool(args.bugzilla or args.launchpad or args.gitlab)
    redhat_requested = bool(args.redhat or args.redhat_all)
    if args.redhat_html and not redhat_requested:
        print("error: --redhat-html requires --redhat VERSION or --redhat-all",
              file=sys.stderr)
        return 2
    if args.auto_only:
        args.auto = True  # --only is an auto request
    if not args.auto and not args.mbox and not args.lore_search \
            and not trackers_requested and not redhat_requested:
        args.auto = True  # the catalog is the default action
    if trackers_requested and not args.tracker_query:
        print("error: --tracker-query is required with "
              "--bugzilla/--launchpad/--gitlab", file=sys.stderr)
        return 2
    if args.prune or args.prune_dry:
        db_path = args.db or default_store_path()
        if not Path(db_path).exists():
            print(f"prune: no known-issue store at {db_path} yet",
                  file=sys.stderr)
            return 0
        store = KnownIssueStore(args.db)
        try:
            cfg = load_known_issue_config()
            report = store.prune(int(cfg["max_records"]),
                                 int(cfg["prune_protect_days"]),
                                 dry_run=args.prune_dry)
            _print_prune_report(report, dry=args.prune_dry)
        finally:
            store.close()
        return 0
    store = KnownIssueStore(args.db)
    seen: set[tuple[str, str]] = set()
    failed = False
    client = None
    state = {"extracted": 0, "attempts": 0, "disabled": False, "consec": 0}
    extract_queue_limit = _extract_queue_limit(args)

    def tracker_progress(message: str) -> None:
        print(f"  {message}", file=sys.stderr, flush=True)
    if args.extract or args.reextract:
        cfg = load_config(provider=args.provider, base_url=args.base_url,
                          model=args.model, api_key=args.api_key)
        client = Client(cfg)
        print(f"extraction via {cfg.base_url} ({cfg.model or 'auto-discover'})",
              file=sys.stderr)
    if args.reextract:
        return _reextract_backfill(store, client, args, state)
    try:
        while True:
            total = {"new": 0, "dedup": 0, "filtered": 0}
            pending_extractions: list = []
            queued_rows: set[int] = set()

            def accumulate(issues: list[dict], relevant_terms=None,
                           _pending=pending_extractions, _queued=queued_rows,
                           _total=total) -> dict:
                # One transaction per fetched batch: thousands of per-row
                # fsyncs dominated re-crawls of the same windows.
                with store.batch():
                    res = _ingest(
                        store, issues, args, seen, client=client, state=state,
                        pending_extractions=(_pending if args.extract else None),
                        queued_rows=_queued,
                        extract_queue_limit=extract_queue_limit,
                        relevant_terms=relevant_terms)
                _total["new"] += res["new"]
                _total["dedup"] += res["dedup"]
                _total["filtered"] += res["filtered"]
                return res

            tracker_jobs = ([("bugzilla", base) for base in args.bugzilla]
                            + ([("launchpad", "")] if args.launchpad else [])
                            + [("gitlab", project) for project in args.gitlab])
            for kind, target in tracker_jobs:
                label = target or kind
                print(f"{kind} search: {args.tracker_query!r} at {label} — waiting…",
                      file=sys.stderr, flush=True)
                started = time.monotonic()
                try:
                    if kind == "bugzilla":
                        issues = fetch_bugzilla(target, args.tracker_query,
                                                limit=args.tracker_limit,
                                                progress=tracker_progress)
                    elif kind == "launchpad":
                        issues = fetch_launchpad(args.tracker_query,
                                                 limit=args.tracker_limit,
                                                 progress=tracker_progress)
                    else:
                        issues = fetch_gitlab(
                            target, args.tracker_query, limit=args.tracker_limit,
                            token=args.gitlab_token
                            or os.environ.get("GITLAB_TOKEN", ""))
                except ValueError as e:
                    print(f"error: {kind} {label}: {e}", file=sys.stderr)
                    failed = True
                    continue
                print(f"  {len(issues)} issue(s) from {label} "
                      f"({time.monotonic() - started:.1f}s)",
                      file=sys.stderr, flush=True)
                accumulate(issues)
            redhat_versions = list(args.redhat)
            if args.redhat_all:
                redhat_versions += list(RHEL_VERSIONS)
            for version in dict.fromkeys(redhat_versions):
                for kind in ("known", "fixed"):
                    print(f"RHEL docs: {version} {kind} issues"
                          f"{' (saved HTML)' if args.redhat_html else ''}…",
                          file=sys.stderr, flush=True)
                    try:
                        issues = load_rhel_docs(version, kind,
                                                html_dir=args.redhat_html)
                    except RedHatDocsError as e:
                        print(f"error: RHEL {version} {kind}: {e}",
                              file=sys.stderr)
                        failed = True
                        continue
                    if args.verbose:
                        print(f"  {len(issues)} issue(s) parsed",
                              file=sys.stderr, flush=True)
                    accumulate(issues)
            if args.auto:
                only = None
                if args.auto_only:
                    resolved, unknown = resolve_ids(args.auto_only)
                    if unknown:
                        print(f"warning: unknown catalog id(s): "
                              f"{', '.join(sorted(unknown))}", file=sys.stderr)
                    only = resolved
                entries = selected_entries(args.auto_max_queries,
                                           only if args.auto_only else None)
                if args.auto_only and not entries:
                    print("error: --only/--auto-only matched no catalog entry",
                          file=sys.stderr)
                    failed = True
                years = list(_auto_years(args))
                items: list[tuple[str, dict, int | None, str]] = []
                for entry in entries:
                    for year in years:
                        items.append(("lore", entry, year,
                                      f"{entry['id']}:{year}"))
                    if entry.get("bugzilla") or entry.get("fedora") \
                            or entry.get("launchpad"):
                        items.append(("tracker", entry, None,
                                      f"{entry['id']}:tracker"))
                try:
                    done = json.loads(store.get_watermark("auto_done") or "{}")
                except ValueError:
                    done = {}
                if not isinstance(done, dict):
                    done = {}
                refresh_days = 0 if args.refresh else max(0, args.refresh_days)
                now = datetime.now(timezone.utc)

                def _fresh(key: str, _done=done, _now=now,
                           _days=refresh_days) -> bool:
                    if _days <= 0:
                        return False
                    stamp = _done.get(key)
                    if not stamp:
                        return False
                    try:
                        age = (_now - datetime.fromisoformat(stamp)).total_seconds()
                    except (TypeError, ValueError):
                        return False
                    return age < _days * 86400

                pending = [item for item in items if not _fresh(item[3])]
                if items:
                    print(f"auto: {len(entries)} catalog entr(ies), "
                          f"{len(items)} work item(s); "
                          f"{len(items) - len(pending)} fresh, "
                          f"{len(pending)} to process; budget "
                          f"{args.auto_max_mb or '∞'} MB, refresh "
                          f"{refresh_days} day(s)", file=sys.stderr, flush=True)
                if items and not pending:
                    print("auto: catalog is up to date; use --refresh to "
                          "re-check now (or wait for the refresh window)",
                          file=sys.stderr)
                budget = args.auto_max_mb * 1024 * 1024 if args.auto_max_mb else None
                used = 0
                auto_new = 0
                auto_items = 0
                auto_errors = 0
                for idx, (kind, entry, year, key) in enumerate(pending, 1):
                    if budget is not None and used >= budget:
                        print(f"  auto: {args.auto_max_mb} MB budget spent; "
                              f"{len(pending) - idx + 1} item(s) remain for the "
                              f"next run", file=sys.stderr)
                        break
                    label = (f"{entry['id']} {year}" if kind == "lore"
                             else entry["id"])
                    print(f"[auto {idx}/{len(pending)}] {kind} {label}",
                          file=sys.stderr, flush=True)
                    item_done = False
                    try:
                        if kind == "lore":
                            default_cap = int(entry.get("max_mb", 32))
                            probe_cap = min(default_cap, _AUTO_PROBE_MB)
                            if budget is not None:
                                probe_cap = min(probe_cap, max(
                                    1, int((budget - used) // (1024 * 1024))))
                            last_mb = [0]

                            def _auto_progress(downloaded: int,
                                               _last=last_mb) -> None:
                                mb = downloaded // (1024 * 1024)
                                if mb >= _last[0] + 8:
                                    _last[0] = mb
                                    print(f"  downloaded {mb} MB…",
                                          file=sys.stderr, flush=True)

                            year_query = (f"{entry['lore']} "
                                          f"d:{year}0101..{year}1231")
                            print(f"  lore {year}: {entry['lore']!r} "
                                  f"(probe ≤ {probe_cap} MB)", file=sys.stderr,
                                  flush=True)
                            try:
                                tmp, truncated = fetch_lore_search(
                                    year_query, full_threads=args.full_threads,
                                    max_mb=probe_cap, progress=_auto_progress,
                                    keep_partial=True)
                            except ValueError as e:
                                message = str(e)
                                if ("HTTP 404" in message
                                        or "empty response" in message):
                                    item_done = True
                                else:
                                    print(f"warning: auto {entry['id']} {year}: "
                                          f"{e}", file=sys.stderr)
                                    auto_errors += 1
                                    item_done = True
                            else:
                                try:
                                    size = Path(tmp).stat().st_size
                                except OSError:
                                    size = 0
                                used += size
                                print(f"  fetched {size / (1024 * 1024):.1f} MB"
                                      f"{' (truncated)' if truncated else ''}, "
                                      f"parsing…", file=sys.stderr, flush=True)
                                try:
                                    year_issues = iter_mbox(
                                        tmp, source=args.source)
                                except Exception as e:  # never kill the run
                                    print(f"warning: auto {entry['id']} {year}: "
                                          f"{e}", file=sys.stderr)
                                    auto_errors += 1
                                    year_issues = []
                                else:
                                    auto_new += accumulate(
                                        year_issues,
                                        relevant_terms=_relevance_terms(
                                            entry["lore"]))["new"]
                                finally:
                                    Path(tmp).unlink(missing_ok=True)
                                item_done = True
                                if truncated:
                                    # The probe carried the newest messages of
                                    # the window; split by month only for the
                                    # months it did not reach (and re-check the
                                    # oldest month, which was cut off).
                                    covered = [m for m in
                                               (_issue_month(i, year)
                                                for i in year_issues) if m]
                                    month_start = min(covered) if covered else 12
                                    print(f"  year window exceeds {probe_cap} MB; "
                                          f"kept probe down to {year}-"
                                          f"{month_start:02d}, splitting months "
                                          f"≤ {month_start:02d}",
                                          file=sys.stderr, flush=True)
                                    for month in range(month_start, 0, -1):
                                        if budget is not None and used >= budget:
                                            item_done = False
                                            break
                                        cap_mb = default_cap
                                        if budget is not None:
                                            cap_mb = min(default_cap, max(
                                                1, int((budget - used) // (1024 * 1024))))
                                        last_day = calendar.monthrange(year, month)[1]
                                        mquery = (f"{entry['lore']} "
                                                  f"d:{year}{month:02d}01.."
                                                  f"{year}{month:02d}{last_day:02d}")
                                        last_mb[0] = 0
                                        print(f"  lore {year}-{month:02d}: "
                                              f"(≤ {cap_mb} MB)", file=sys.stderr,
                                              flush=True)
                                        try:
                                            mtmp, mtrunc = fetch_lore_search(
                                                mquery,
                                                full_threads=args.full_threads,
                                                max_mb=cap_mb,
                                                progress=_auto_progress,
                                                keep_partial=True)
                                        except ValueError as me:
                                            mm = str(me)
                                            if ("HTTP 404" in mm
                                                    or "empty response" in mm):
                                                continue
                                            print(f"warning: auto "
                                                  f"{entry['id']} {year}-"
                                                  f"{month:02d}: {me}",
                                                  file=sys.stderr)
                                            auto_errors += 1
                                            continue
                                        try:
                                            msize = Path(mtmp).stat().st_size
                                        except OSError:
                                            msize = 0
                                        used += msize
                                        print(f"  fetched "
                                              f"{msize / (1024 * 1024):.1f} MB"
                                              f"{' (truncated)' if mtrunc else ''}, "
                                              f"parsing…", file=sys.stderr,
                                              flush=True)
                                        try:
                                            m_issues = iter_mbox(
                                                mtmp, source=args.source)
                                        except Exception as me:  # keep going
                                            print(f"warning: auto "
                                                  f"{entry['id']} {year}-"
                                                  f"{month:02d}: {me}",
                                                  file=sys.stderr)
                                            auto_errors += 1
                                        else:
                                            auto_new += accumulate(
                                                m_issues,
                                                relevant_terms=_relevance_terms(
                                                    entry["lore"]))["new"]
                                        finally:
                                            Path(mtmp).unlink(missing_ok=True)
                        else:
                            if entry.get("bugzilla"):
                                base = entry.get("tracker_base",
                                                 DEFAULT_TRACKER_BASE)
                                print(f"  bugzilla: {entry['bugzilla']!r} at "
                                      f"{base}", file=sys.stderr, flush=True)
                                try:
                                    issues = fetch_bugzilla(
                                        base, entry["bugzilla"],
                                        limit=entry.get("tracker_limit", 8),
                                        progress=tracker_progress)
                                except ValueError as e:
                                    print(f"warning: auto {entry['id']}: {e}",
                                          file=sys.stderr)
                                    auto_errors += 1
                                else:
                                    auto_new += accumulate(
                                        issues,
                                        relevant_terms=_relevance_terms(
                                            entry["bugzilla"]))["new"]
                            if entry.get("fedora"):
                                print(f"  fedora bugzilla: "
                                      f"{entry['fedora']!r}", file=sys.stderr,
                                      flush=True)
                                try:
                                    issues = fetch_bugzilla(
                                        DEFAULT_FEDORA_BASE, entry["fedora"],
                                        limit=entry.get("tracker_limit", 8),
                                        progress=tracker_progress)
                                except ValueError as e:
                                    print(f"warning: auto {entry['id']}: {e}",
                                          file=sys.stderr)
                                    auto_errors += 1
                                else:
                                    auto_new += accumulate(
                                        issues,
                                        relevant_terms=_relevance_terms(
                                            entry["fedora"]))["new"]
                            if entry.get("launchpad"):
                                print(f"  launchpad: "
                                      f"{entry['launchpad']!r}", file=sys.stderr,
                                      flush=True)
                                try:
                                    issues = fetch_launchpad(
                                        entry["launchpad"],
                                        limit=entry.get("tracker_limit", 8),
                                        progress=tracker_progress)
                                except ValueError as e:
                                    print(f"warning: auto {entry['id']}: {e}",
                                          file=sys.stderr)
                                    auto_errors += 1
                                else:
                                    auto_new += accumulate(
                                        issues,
                                        relevant_terms=_relevance_terms(
                                            entry["launchpad"]))["new"]
                            item_done = True
                    finally:
                        auto_items += 1
                        if item_done:
                            done[key] = now.isoformat()
                            store.set_watermark(
                                "auto_done", json.dumps(done, sort_keys=True))
                    if not item_done:
                        break
                if pending:
                    print(f"auto: {auto_items} work item(s) attempted, "
                          f"{used / (1024 * 1024):.1f} MB, +{auto_new} new "
                          f"issue(s), {auto_errors} source error(s); "
                          f"{len(pending) - auto_items} item(s) pending",
                          file=sys.stderr, flush=True)
            paths = list(args.mbox)
            temps: list[str] = []
            try:
                for query in args.lore_search:
                    mode = "full threads" if args.full_threads else "results only"
                    print(f"lore search: {query!r} ({mode}) — waiting for lore…",
                          file=sys.stderr, flush=True)
                    last_mb = [0]

                    def _progress(total: int, _last=last_mb) -> None:
                        mb = total // (1024 * 1024)
                        if mb >= _last[0] + 8:
                            _last[0] = mb
                            print(f"  downloaded {mb} MB…", file=sys.stderr, flush=True)

                    try:
                        tmp, _trunc = fetch_lore_search(
                            query, full_threads=args.full_threads,
                            max_mb=args.max_download_mb,
                            progress=_progress)
                        try:
                            size = Path(tmp).stat().st_size
                            print(f"  fetched {size / (1024 * 1024):.1f} MB, parsing…",
                                  file=sys.stderr, flush=True)
                        except OSError:
                            pass
                        paths.append(tmp)
                        temps.append(tmp)
                    except ValueError as e:
                        print(f"error: lore search {query!r}: {e}", file=sys.stderr)
                        failed = True
                for path in paths:
                    if not Path(path).exists():
                        print(f"error: mbox not found: {path}", file=sys.stderr)
                        failed = True
                        continue
                    try:
                        issues = iter_mbox(path, source=args.source)
                    except ValueError as e:
                        print(f"error: {path}: {e}", file=sys.stderr)
                        failed = True
                        continue
                    if args.verbose:
                        print(f"  {len(issues)} message(s) parsed from {path}",
                              file=sys.stderr, flush=True)
                    accumulate(issues)
            finally:
                for tmp in temps:
                    Path(tmp).unlink(missing_ok=True)
            # Crawl first, extract once: the cap is spent on the globally
            # highest-priority candidates, not on whichever batch came first.
            if args.extract and pending_extractions:
                _flush_extractions(store, pending_extractions, client, args, state)
            _auto_prune(store)
            st = store.stats()
            print(f"learn: +{total['new']} new, {total['dedup']} dedup, "
                  f"{total['filtered']} noise filtered, {state['extracted']} extracted "
                  f"({state['attempts']} LLM attempt(s); store: {st['total']} issues, "
                  f"{len(st['subsystems'])} subsystems)")
            if not args.loop:
                break
            time.sleep(max(1, args.interval))
    finally:
        store.close()
    return 2 if failed and not args.loop else 0


@register("command", order=21,
          description="problem distillation: ingest the catalog and LLM-distill "
                      "root causes and fix pointers")
def distill(argv: list[str]) -> int:
    """`dmesg-agent distill ...` = `learn --extract ...` (the distillation pass)."""
    if "--extract" not in argv:
        argv = ["--extract", *argv]
    return learn(argv)
