"""Version-tagged RHEL known/fixed issues from the official documentation.

docs.redhat.com blocks automated clients (HTTP 403). This module therefore
supports two honest paths:

  * `--redhat-html DIR` parses pages the user saved from the official docs in a
    browser (files like ``10.3-known.html`` / ``10.3-fixed.html``);
  * a direct fetch is attempted and, on 403, fails with instructions instead of
    spoofing a browser or bypassing the protection.

Each issue becomes a compact, version-tagged record (title + bounded summary +
anchor URL). The version tag is mandatory: diagnosis recall only considers a
document when the reported RHEL major.minor matches exactly.
"""

from __future__ import annotations

import hashlib
import re
import urllib.error
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

from . import __version__

DOC_BASE = ("https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/"
            "{major}/whats_new-rhel_{major}_{minor}_{kind}")
RHEL_VERSIONS = ("10.3", "10.2", "10.1", "10.0")
UA = f"dmesg-agent/{__version__} (+Kean Ren <renhai2.k@gmail.com>)"
MAX_BYTES = 5 * 1024 * 1024

_GENERIC_TITLES = {
    "known issues", "fixed issues", "bug fixes", "overview", "introduction",
    "new features", "technology previews", "deprecated functionality",
    "revision history", "providing feedback", "legal notice", "abstract",
    "table of contents", "important", "enhancements", "additional resources",
}


class RedHatDocsError(ValueError):
    pass


def doc_url(version: str, kind: str) -> str:
    major, _, minor = version.partition(".")
    if not major.isdigit() or not minor.isdigit():
        raise RedHatDocsError(f"invalid RHEL version {version!r} (expected MAJOR.MINOR)")
    return DOC_BASE.format(major=major, minor=minor, kind=kind)


def fetch_html(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(
        url, headers={"User-Agent": UA, "Accept": "text/html",
                      "Accept-Language": "en-US,en;q=0.9"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as e:
        if e.code == 403:
            raise RedHatDocsError(
                "docs.redhat.com returned HTTP 403 (automated access is "
                "blocked). Save the official page in a browser and import it: "
                f"`dmesg-agent learn --redhat <version> --redhat-html DIR` "
                f"(expected files like 10.3-known.html). URL: {url}") from e
        raise RedHatDocsError(f"RHEL docs fetch failed: HTTP {e.code} ({url})") from e
    except OSError as e:
        raise RedHatDocsError(f"RHEL docs fetch failed: {e} ({url})") from e
    if len(raw) > MAX_BYTES:
        raise RedHatDocsError("RHEL docs page is unexpectedly large")
    return raw.decode("utf-8", errors="replace")


class _IssuesParser(HTMLParser):
    """Collect heading + following text blocks as candidate issue entries."""

    def __init__(self):
        super().__init__()
        self.items: list[dict] = []
        self._in_heading = False
        self._in_dt = False
        self._heading: list[str] = []
        self._anchor: str | None = None
        self._current: dict | None = None

    def handle_starttag(self, tag, attrs):
        if tag in ("h2", "h3", "h4"):
            self._in_heading = True
            self._heading = []
            self._anchor = None
            for key, value in attrs:
                if key == "id":
                    self._anchor = value
        elif tag == "dt":
            self._in_dt = True
            self._heading = []
            self._anchor = None
            for key, value in attrs:
                if key == "id":
                    self._anchor = value
        elif tag == "a" and (self._in_heading or self._in_dt):
            for key, value in attrs:
                if key in ("id", "name") and not self._anchor:
                    self._anchor = value
        elif self._current is not None and tag in ("p", "li", "td", "dd", "div"):
            self._current["body"].append(" ")

    def handle_data(self, data):
        if self._in_heading or self._in_dt:
            self._heading.append(data)
        elif self._current is not None:
            self._current["body"].append(data)

    def handle_endtag(self, tag):
        if tag in ("h2", "h3", "h4") and self._in_heading:
            self._in_heading = False
            title = " ".join("".join(self._heading).split())
            self._current = {"title": title, "body": [], "anchor": self._anchor}
            self.items.append(self._current)
        elif tag == "dt" and self._in_dt:
            self._in_dt = False
            title = " ".join("".join(self._heading).split())
            self._current = {"title": title, "body": [], "anchor": self._anchor}
            self.items.append(self._current)
        elif self._current is not None and tag in ("p", "li", "td", "dd", "div"):
            self._current["body"].append(" ")


def _clean_title(title: str) -> str:
    return " ".join(str(title or "").split())[:200]


def _clean_body(chunks: list[str], limit: int = 800) -> str:
    return " ".join(" ".join(chunks).split())[:limit]


def parse_rhel_html(html: str, version: str, kind: str, page_url: str) -> list[dict]:
    parser = _IssuesParser()
    parser.feed(html or "")
    issues: list[dict] = []
    seen: set[str] = set()
    for item in parser.items:
        title = _clean_title(item["title"])
        body = _clean_body(item["body"])
        if not title or title.lower().strip(" .:") in _GENERIC_TITLES:
            continue
        if len(title) < 12 or len(body) < 25:
            continue
        anchor = str(item.get("anchor") or "").strip()
        key = anchor or hashlib.sha1(
            f"{version}:{kind}:{title}".encode()).hexdigest()[:16]
        if key in seen:
            continue
        seen.add(key)
        url = f"{page_url.split('#')[0]}#{anchor}" if anchor else page_url
        issues.append({
            "source": "redhat-docs",
            "source_id": f"rhel-{version}-{kind}-{key}",
            "url": url,
            "title": title,
            "body": body,
            "date": "",
            "version_tag": f"RHEL {version}",
            "status": "fixed" if kind == "fixed" else "known",
            "keep": True,
            "distilled": True,
            "root_cause": body[:200],
            "fix": {"url": url} if kind == "fixed" else {},
            "confidence": 0.5,
        })
    return issues


def load_rhel_docs(version: str, kind: str, html_dir: str | None = None) -> list[dict]:
    """Return version-tagged issues for one RHEL version and kind."""
    version = str(version or "").strip()
    if kind not in ("known", "fixed"):
        raise RedHatDocsError(f"invalid RHEL doc kind {kind!r}")
    url = doc_url(version, kind)
    if html_dir:
        root = Path(html_dir)
        candidates = [
            root / f"{version}-{kind}.html",
            root / f"whats_new-rhel_{version.replace('.', '_')}_{kind}.html",
            root / f"rhel_{version.replace('.', '_')}_{kind}.html",
            root / f"{version}-{kind}.htm",
        ]
        path = next((p for p in candidates if p.is_file()), None)
        if path is None:
            raise RedHatDocsError(
                f"no saved page for RHEL {version} {kind} in {root} "
                f"(tried {', '.join(p.name for p in candidates)})")
        try:
            html = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            raise RedHatDocsError(f"cannot read {path}: {e}") from e
    else:
        html = fetch_html(url)
    issues = parse_rhel_html(html, version, kind, url)
    if not issues:
        raise RedHatDocsError(
            f"no issues parsed from RHEL {version} {kind} page — the page "
            f"layout may differ; pass a browser-saved HTML file")
    return issues
