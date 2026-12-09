"""Refetch a known-issue source by its stored pointer (lazy extraction).

The store deliberately keeps only pointers (title, source id, URLs) — no
comment or patch text. When a diagnosis recalls an unextracted record, this
module fetches the original source on demand so it can be distilled and cached.
Public archives/APIs only, with the same honest User-Agent as `learn`.

Supported: lore (thread mbox), Bugzilla (first reporter comment), Launchpad
(bug description), GitLab (issue). Failures return None; the caller keeps the
record as an index-only lead.
"""

from __future__ import annotations

import gzip
import io
import mailbox
import tempfile
import urllib.parse
import urllib.request
from email.header import decode_header, make_header
from pathlib import Path

from . import __version__
from .logutil import get_logger
from .trackers import LAUNCHPAD_API, _get_json

log = get_logger("source_fetch")
UA = f"dmesg-agent/{__version__} (+Kean Ren <renhai2.k@gmail.com>)"
MAX_BYTES = 32 * 1024 * 1024


def _decode_subject(value: str) -> str:
    try:
        return str(make_header(decode_header(value or ""))).strip()
    except Exception as e:  # malformed RFC 2047 headers must not abort ingest
        log.debug("cannot decode subject: %s", e)
        return (value or "").strip()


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
    except Exception as e:  # malformed MIME part: treat as an empty body
        log.debug("cannot decode message body: %s", e)
        return ""


def _fetch_lore(row: dict, cache: dict | None = None
                ) -> tuple[str, str] | None:
    source_id = str(row.get("source_id") or "").strip()
    if not source_id:
        return None
    if cache is not None and source_id in cache:
        return cache[source_id]
    # Always use the official archive and construct the thread URL from the
    # message-id; never fetch an arbitrary URL from a shared store.
    thread_url = ("https://lore.kernel.org/all/"
                  f"{urllib.parse.quote(source_id, safe='@')}/t.mbox.gz")
    req = urllib.request.Request(
        thread_url, headers={"User-Agent": UA,
                             "Accept": "application/gzip, application/mbox, */*"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        return None
    if raw[:2] == b"\x1f\x8b":
        # Bound the decompressed size too: a 32 MB download must not expand
        # into a memory-exhausting gzip bomb.
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
            raw = gz.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return None
    fd, tmp = tempfile.mkstemp(suffix=".mbox")
    Path(tmp).write_bytes(raw)
    found: tuple[str, str] | None = None
    try:
        box = mailbox.mbox(tmp, create=False)
        try:
            for msg in box:
                mid = (msg.get("Message-ID") or "").strip().strip("<>")
                if not mid:
                    continue
                title = _decode_subject(msg.get("Subject") or "")
                entry = (title or str(row.get("title") or ""),
                         _message_body(msg))
                # A thread download serves every message it carries: rows from
                # the same thread (report + fix patch) must not re-fetch.
                if cache is not None:
                    cache[mid] = entry
                if mid == source_id and found is None:
                    found = entry
        finally:
            box.close()
    finally:
        Path(tmp).unlink(missing_ok=True)
    return found


def _fetch_bugzilla(row: dict) -> tuple[str, str] | None:
    source = str(row.get("source") or "")
    host = source.split(":", 1)[1] if ":" in source else ""
    if not host:
        return None
    base = host if host.startswith(("http://", "https://")) else f"https://{host}"
    data = _get_json(f"{base}/rest/bug/{row['source_id']}/comment", timeout=30)
    if not isinstance(data, dict):
        return None
    by_bug = data.get("bugs") or {}
    entry = by_bug.get(str(row["source_id"])) or by_bug.get(row["source_id"]) or {}
    if isinstance(entry, dict):
        comments = entry.get("comments") or []
    elif isinstance(entry, list):
        comments = entry
    else:
        comments = []
    if not comments:
        return None
    return str(row.get("title") or ""), str(comments[0].get("text") or "")


def _fetch_launchpad(row: dict) -> tuple[str, str] | None:
    data = _get_json(f"{LAUNCHPAD_API}/bugs/{row['source_id']}", timeout=30)
    if not isinstance(data, dict):
        return None
    return (str(data.get("title") or row.get("title") or ""),
            str(data.get("description") or ""))


def _fetch_gitlab(row: dict) -> tuple[str, str] | None:
    source = str(row.get("source") or "")
    if not source.startswith("gitlab:"):
        return None
    host_path = source.split(":", 1)[1]
    if "/" not in host_path:
        return None
    host, path = host_path.split("/", 1)
    source_id = str(row.get("source_id") or "")
    iid = source_id.rsplit("!", 1)[-1]
    import os
    import urllib.parse
    url = (f"https://{host}/api/v4/projects/"
           f"{urllib.parse.quote(path, safe='')}/issues/{iid}")
    token = os.environ.get("GITLAB_TOKEN", "")
    data = _get_json(url, timeout=30,
                     extra_headers={"PRIVATE-TOKEN": token} if token else None)
    if not isinstance(data, dict):
        return None
    return (str(data.get("title") or row.get("title") or ""),
            str(data.get("description") or ""))


def fetch_source(row: dict, cache: dict | None = None
                 ) -> tuple[str, str] | None:
    """Fetch (title, body) for a stored record; None on any failure.

    `cache` (optional, caller-scoped) lets one lore thread download serve
    every message-id it carries within a single run.
    """
    source = str(row.get("source") or "")
    try:
        if source.startswith("bugzilla:"):
            return _fetch_bugzilla(row)
        if source == "launchpad":
            return _fetch_launchpad(row)
        if source.startswith("gitlab:"):
            return _fetch_gitlab(row)
        if source.startswith("lore"):
            return _fetch_lore(row, cache)
    except Exception as e:  # network/parse failure: keep the record index-only
        log.debug("refetch failed for %s: %s", source or "?", e)
        return None
    return None
