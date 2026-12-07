"""Read-only Jira connector: pull one issue and its attachments into an issue bundle.

This turns a Jira ticket into the input shape ``--bundle`` expects: the issue
JSON plus its description and comments as reporter *context* (never evidence),
and every log-like attachment downloaded so the bundle loader can compare
artifacts across kernel/driver versions — the Sutton-bot style of root-causing,
fed straight from the tracker the user already files bugs in.

Safety:
  - read-only (HTTP GET only); it never edits, comments on or transitions an issue;
  - the token is read from the environment, never taken from argv, so it cannot
    land in shell history or a run archive;
  - TLS verification is on by default (an internal CA can be supplied with
    DMESG_AGENT_JIRA_CA_BUNDLE); there is no "skip verification" switch;
  - attachment names are sanitized to a basename — no path traversal into dest.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from .errors import CollectError

JIRA_TOKEN_ENV = "DMESG_AGENT_JIRA_TOKEN"
JIRA_USER_ENV = "DMESG_AGENT_JIRA_USER"
JIRA_URL_ENV = "DMESG_AGENT_JIRA_URL"
JIRA_CA_ENV = "DMESG_AGENT_JIRA_CA_BUNDLE"

UA = "dmesg-agent/1.0 (+jira read-only)"
MAX_ATTACHMENT_BYTES = 250 * 1024 * 1024
# reporter documentation (context), and the text-ish extensions worth ingesting
CONTEXT_SUFFIXES = {".txt", ".md", ".log.txt"}


class JiraError(CollectError):
    """A Jira fetch failed (auth, network, or a non-2xx response)."""


def _http_get(url: str, headers: dict, timeout: int = 30) -> tuple[int, bytes]:
    """One GET. Isolated so tests can substitute a fake transport offline."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    cafile = os.environ.get(JIRA_CA_ENV) or None
    context = None
    if cafile:
        import ssl
        context = ssl.create_default_context(cafile=cafile)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except OSError as e:
        raise JiraError(f"Jira request to {url} failed: {e}") from e


def _auth_header(token: str) -> str:
    user = os.environ.get(JIRA_USER_ENV, "").strip()
    if user:
        raw = f"{user}:{token}".encode()
        return "Basic " + base64.b64encode(raw).decode()
    return "Bearer " + token


def _resolve_base(cli_base: str | None) -> str:
    base = (cli_base or os.environ.get(JIRA_URL_ENV) or "").strip().rstrip("/")
    if not base:
        raise JiraError(
            "no Jira base URL: pass --jira-url or set "
            f"{JIRA_URL_ENV} (e.g. https://jira.internal.example)")
    if not base.startswith(("http://", "https://")):
        base = "https://" + base
    return base


def _safe_name(name: str) -> str:
    name = os.path.basename((name or "").replace("\\", "/")).strip()
    name = "".join(c for c in name if c >= " " and c != ":").strip()
    if name in ("", ".", ".."):
        name = "attachment"
    return name[:120]


def fetch_issue(key: str, dest: str, base_url: str | None = None,
                timeout: int = 30, max_attachments: int = 40) -> dict:
    """GET one issue into ``dest`` as an issue bundle. Returns a summary dict.

    Raises JiraError for missing config, auth failure or a non-2xx response.
    """
    if not key or not key.strip():
        raise JiraError("an issue key is required (e.g. SUTTON-5241)")
    key = key.strip()
    token = os.environ.get(JIRA_TOKEN_ENV, "").strip()
    if not token:
        raise JiraError(
            f"no Jira token: set {JIRA_TOKEN_ENV} in the environment "
            f"(the token is never accepted on the command line)")
    base = _resolve_base(base_url)
    headers = {"User-Agent": UA, "Accept": "application/json",
               "Authorization": _auth_header(token)}

    issue_url = f"{base}/rest/api/2/issue/{urllib.parse.quote(key)}"
    status, body = _http_get(issue_url, headers, timeout=timeout)
    if status == 404:
        raise JiraError(f"issue {key} not found at {base} (HTTP 404)")
    if status in (401, 403):
        raise JiraError(f"authentication failed for {base} (HTTP {status}) — "
                        f"check {JIRA_TOKEN_ENV}")
    if status != 200:
        raise JiraError(f"Jira returned HTTP {status} for {issue_url}")
    try:
        issue = json.loads(body.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as e:
        raise JiraError(f"Jira returned non-JSON for {issue_url}: {e}") from e

    os.makedirs(dest, exist_ok=True)
    fields = issue.get("fields", {})
    summary = {"key": issue.get("key", key),
               "summary": fields.get("summary", ""),
               "status": (fields.get("status") or {}).get("name", ""),
               "description": _field_text(fields.get("description", ""))}

    with open(os.path.join(dest, "issue.json"), "w", encoding="utf-8") as f:
        json.dump(issue, f, ensure_ascii=False, indent=2)
    if summary["description"]:
        with open(os.path.join(dest, "description.txt"), "w",
                  encoding="utf-8") as f:
            f.write(summary["description"])
    comments = _comments(fields)
    if comments:
        with open(os.path.join(dest, "comments.txt"), "w", encoding="utf-8") as f:
            f.write(comments)

    downloaded: list[str] = []
    skipped: list[str] = []
    seen: set[str] = set()
    for att in (fields.get("attachment") or [])[:max_attachments]:
        fname = _safe_name(att.get("filename", ""))
        url = att.get("content", "")
        size = att.get("size", 0) or 0
        if not url:
            continue
        if size and size > MAX_ATTACHMENT_BYTES:
            skipped.append(f"{fname}: {size} bytes exceeds the limit")
            continue
        out = _unique_path(dest, fname, seen)
        try:
            st, data = _http_get(url, headers, timeout=timeout)
        except JiraError as e:
            skipped.append(f"{fname}: {e}")
            continue
        if st != 200:
            skipped.append(f"{fname}: HTTP {st}")
            continue
        with open(out, "wb") as f:
            f.write(data)
        downloaded.append(os.path.basename(out))
    summary["attachments"] = downloaded
    summary["skipped"] = skipped
    summary["dest"] = dest
    return summary


def _field_text(value) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return str(value.get("value") or value.get("content") or "")
    return "" if value is None else str(value)


def _comments(fields: dict) -> str:
    items = ((fields.get("comment") or {}).get("comments")) or []
    parts: list[str] = []
    for c in items:
        author = ((c.get("author") or {}).get("displayName")
                  or (c.get("author") or {}).get("name") or "?")
        body = _field_text(c.get("body", ""))
        created = c.get("created", "")[:10]
        if body.strip():
            parts.append(f"### {author} ({created})\n{body.strip()}")
    return "\n\n".join(parts)


def _unique_path(dest: str, name: str, seen: set[str]) -> str:
    stem, ext = os.path.splitext(name)
    candidate, n = name, 1
    while candidate.lower() in seen:
        candidate = f"{stem}-{n}{ext}"
        n += 1
    seen.add(candidate.lower())
    return os.path.join(dest, candidate)
