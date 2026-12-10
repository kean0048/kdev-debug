"""lore.kernel.org access: POST-form mbox search download and mbox parsing.

Split out of ``plugins/learn.py`` (pure I/O + parsing, no CLI state). The
`learn` command plugin re-exports these names.
"""

from __future__ import annotations

import email
import email.utils
import gzip
import mailbox
import os
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zlib
from datetime import datetime
from email.header import decode_header, make_header
from pathlib import Path

from . import __version__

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
