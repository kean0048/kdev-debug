"""Command plugin `dmesg-agent jira`: read-only Jira ingestion into an issue bundle.

    dmesg-agent jira fetch SUTTON-5241 --dest /tmp/sutton-5241
    dmesg-agent --bundle /tmp/sutton-5241

`fetch` pulls the issue (description + comments as reporter context) and every
attachment (logs, sosreports, nvidia-bug-reports) into a directory that
``--bundle`` then analyzes across kernel/driver versions. The token is read only
from the environment (DMESG_AGENT_JIRA_TOKEN); the connector is GET-only and
never writes back to Jira.
"""

from __future__ import annotations

import argparse
import os
import sys

from ..jira import (JIRA_CA_ENV, JIRA_TOKEN_ENV, JIRA_URL_ENV, JIRA_USER_ENV,
                    JiraError, fetch_issue)
from . import register


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dmesg-agent jira",
        description="read-only Jira issue ingestion into an issue bundle directory")
    sub = p.add_subparsers(dest="action", required=True)
    f = sub.add_parser("fetch", help="download one issue + its attachments into a directory")
    f.add_argument("key", help="issue key, e.g. SUTTON-5241")
    f.add_argument("--dest", metavar="DIR", required=True,
                   help="bundle directory to populate (feeds `dmesg-agent --bundle DIR`)")
    f.add_argument("--jira-url", metavar="URL",
                   help=f"Jira base URL (or {JIRA_URL_ENV})")
    f.add_argument("--max-attachments", type=int, default=40)
    f.add_argument("-v", "--verbose", action="store_true")
    return p


@register("command", name="jira",
          description="read-only Jira issue/attachment fetch into an issue bundle")
def jira(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    if args.action == "fetch":
        return _fetch(args)
    return 2


def _fetch(args) -> int:
    if not _token_present():
        print(f"error: {JIRA_TOKEN_ENV} is not set — the Jira token is only read "
              f"from the environment (never the command line), and "
              f"{JIRA_USER_ENV}/{JIRA_URL_ENV}/{JIRA_CA_ENV} configure user, base "
              f"URL and an internal CA", file=sys.stderr)
        return 2
    try:
        summary = fetch_issue(args.key, args.dest, base_url=args.jira_url,
                              max_attachments=args.max_attachments)
    except JiraError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"fetched {summary['key']}: {summary.get('summary', '')}")
    print(f"  status: {summary.get('status') or '?'}")
    print(f"  description: {'yes' if summary.get('description') else 'no'}"
          f"  comments: {'yes' if _exists(args.dest, 'comments.txt') else 'no'}")
    print(f"  attachments: {len(summary.get('attachments', []))} downloaded"
          + (f", {len(summary['skipped'])} skipped" if summary.get("skipped") else ""))
    for a in summary.get("attachments", []):
        print(f"    - {a}")
    if args.verbose:
        for s in summary.get("skipped", []):
            print(f"    (skipped) {s}")
    print(f"\nanalyze it as an issue bundle:\n"
          f"  dmesg-agent --bundle {args.dest}")
    return 0


def _token_present() -> bool:
    return bool(os.environ.get(JIRA_TOKEN_ENV, "").strip())


def _exists(dest: str, name: str) -> bool:
    return os.path.exists(os.path.join(dest, name))
