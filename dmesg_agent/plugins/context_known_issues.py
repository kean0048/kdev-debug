"""Context plugin: recall community known issues for this diagnosis (stage 4).

Every suspicious block is classified and scored separately against the store;
the top matches are injected as clearly-marked external context — never as
evidence, never as instructions. Un-extracted high-scoring matches are fetched
from their original source and distilled on demand (lazy extraction), then
cached, so each diagnosis only pays for the records it actually needs.

A post hook attaches the recall trace (store, matches, model usage) to the
result so the report can show whether the community store affected the
diagnosis at all.
"""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path

from ..config import load_config, load_known_issue_config
from ..extractor import extract_issue
from ..knownissues import KnownIssueStore, classify_text, default_store_path
from ..llm import Client
from ..prompts import render_known_issues
from ..source_fetch import fetch_source
from . import register

_MAX_BLOCK_CHARS = 20_000
_RHEL_PATTERNS = (
    re.compile(r"(?i)\b(?:rhel|red\s*hat\s+enterprise\s+linux|"
               r"redhat\s+enterprise\s+linux)\s*(?:v(?:ersion)?\s*)?"
               r"(\d+)\.(\d+)\b"),
    re.compile(r"(?i)\brhel[-_ ]?(\d+)\.(\d+)\b"),
)


def _detect_rhel_version(ctx) -> str | None:
    """Product version for version-tagged docs: issue text first, distro next.

    The reporter's description wins over the collected distro string; a bare
    kernel version is never treated as a RHEL version.
    """
    texts = [getattr(ctx, "issue_text", "") or ""]
    bundle = getattr(ctx, "bundle", None)
    if bundle is not None:
        texts.append(getattr(bundle, "distro", "") or "")
    for text in texts:
        for pattern in _RHEL_PATTERNS:
            match = pattern.search(str(text))
            if match:
                return f"RHEL {match.group(1)}.{match.group(2)}"
    return None


def _feedback_usage(store_path, usage: list[dict]) -> None:
    """Write the model's usage verdicts back into the store.

    `applied` records gain value for the retention policy (`prune`); the
    feedback must never break the run, so every failure is a warning.
    """
    if not store_path or not Path(str(store_path)).exists():
        return
    try:
        with KnownIssueStore(store_path) as store:
            store.record_usage(usage)
    except Exception as e:
        print(f"warning: known-issue usage feedback failed ({e})",
              file=sys.stderr)


def _reload(store, matches: list[dict]) -> list[dict]:
    """Re-read rows after lazy extraction, keeping match metadata."""
    out: list[dict] = []
    for match in matches:
        fresh = store.get(match["id"])
        if fresh:
            for key in ("block", "score", "match", "similarity"):
                if key in match:
                    fresh[key] = match[key]
            out.append(fresh)
        else:
            out.append(match)
    return out


def _lazy_extract(ctx, store, matches: list[dict], cfg: dict) -> list[dict]:
    """Fetch + extract unextracted top matches on demand; cache in the store.

    Off unless the config enables it or the run passes --lazy-extract: this is
    the only step of a diagnosis that talks to third-party hosts.
    """
    if getattr(ctx.args, "no_lazy_extract", False):
        return matches
    if not (cfg.get("lazy_extract") or getattr(ctx.args, "lazy_extract", False)):
        return matches
    limit = int(cfg.get("max_lazy_extract", 0))
    targets = [m for m in matches if not m.get("extracted")][:max(0, limit)]
    if not targets:
        return matches
    try:
        client = Client(load_config(
            provider=getattr(ctx.args, "provider", None),
            base_url=getattr(ctx.args, "base_url", None),
            model=getattr(ctx.args, "model", None),
            api_key=getattr(ctx.args, "api_key", None)))
    except Exception as e:
        print(f"warning: lazy extraction unavailable ({e})", file=sys.stderr)
        return matches
    budget = int(cfg.get("lazy_extract_budget", 0) or 0)
    deadline = time.monotonic() + budget if budget else None
    thread_cache: dict = {}
    done = 0
    for pos, match in enumerate(targets):
        if deadline is not None and time.monotonic() >= deadline:
            # Bound the first-diagnosis latency: the rest stay index-only
            # leads (the recall is still useful without a distilled cause).
            print(f"  lazy extraction: {budget}s budget reached; "
                  f"{len(targets) - pos} record(s) left as index-only leads",
                  file=sys.stderr, flush=True)
            break
        source = fetch_source(match, cache=thread_cache)
        if not source:
            continue
        title, body = source
        try:
            data = extract_issue(client, title, body)
        except Exception as e:
            # One bad message must not abandon the remaining records; the
            # budget deadline above bounds a dead-endpoint worst case.
            print(f"warning: lazy extraction failed for #{match['id']} "
                  f"({type(e).__name__}: {e}); continuing", file=sys.stderr)
            continue
        if not data:
            continue
        fix = dict(data.get("fix") or {})
        for key in ("bug", "url"):
            if (match.get("fix") or {}).get(key) and not fix.get(key):
                fix[key] = match["fix"][key]
        store.set_extraction(
            match["id"], symptom=data.get("symptom", ""),
            root_cause=data.get("root_cause", ""), fix=fix,
            log_snippets=data.get("log_snippets") or [],
            confidence=data.get("confidence", 0.0),
            model=getattr(client, "last_model", None) or "")
        done += 1
        print(f"  lazy-extract: #{match['id']} "
              f"{str(match.get('title', ''))[:60]}", file=sys.stderr, flush=True)
    if done:
        print(f"  lazy extraction: {done}/{len(targets)} record(s) distilled",
              file=sys.stderr, flush=True)
        return _reload(store, matches)
    return matches


@register("context", order=30,
          description="known-issue recall from the community store (not evidence)")
def known_issues(ctx) -> None:
    if getattr(ctx.args, "no_known_issues", False):
        ctx.known_issues_meta = {"status": "disabled"}
        return
    db = getattr(ctx.args, "known_issues_db", None) or default_store_path()
    if not Path(db).exists():
        ctx.known_issues_meta = {"status": "no-store", "store": str(db)}
        return
    cfg = load_known_issue_config()
    top_n = int(cfg.get("top_matches", 10))
    weights = cfg.get("weights") or None
    rhel_version = _detect_rhel_version(ctx)
    if rhel_version:
        ctx.log("[4/5]", f"RHEL version for version-tagged docs: {rhel_version}")
    try:
        with KnownIssueStore(db) as store:
            total = store.count()
            queries: list[tuple[str, dict]] = []
            for block in ctx.blocks:
                text = "\n".join(ctx.lines[block.start - 1:block.end])
                if not text.strip():
                    continue
                cls = classify_text("", text[:_MAX_BLOCK_CHARS])
                core = cls.core or {}
                queries.append((f"L{block.start}-{block.end}", dict(
                    fingerprint=cls.fingerprint,
                    fault_classes=cls.fault_classes,
                    subsystems=cls.subsystems, tokens=cls.tokens,
                    templates=cls.templates,
                    has_log=cls.has_log,
                    has_dev=bool(core.get("dev")),
                    has_codes=bool(core.get("codes")))))
            # one store scan for all blocks (search_multi), not one per block
            matches = store.search_multi(
                queries, limit=top_n, weights=weights,
                version_filter=rhel_version) if queries else []
            matches = _lazy_extract(ctx, store, matches, cfg)
            try:
                # retention feedback: these records proved their index useful
                store.record_matches([m["id"] for m in matches])
            except Exception as e:
                print(f"warning: known-issue match feedback failed ({e})",
                      file=sys.stderr)
    except Exception as e:  # a recall failure must not break diagnosis
        ctx.known_issues_meta = {"status": "error", "store": str(db),
                                 "error": f"{type(e).__name__}: {e}"}
        print(f"warning: known-issue recall failed ({e})", file=sys.stderr)
        return
    ctx.known_issues = matches
    ctx.known_issues_meta = {
        "status": "matched" if matches else "no-match",
        "store": str(db), "store_total": total, "matches": matches,
    }
    if rhel_version:
        ctx.known_issues_meta["version"] = rhel_version
    if not matches:
        ctx.log("[4/5]", f"known issues: 0 matches (store: {total} issues)")
        return
    ctx.known_issues_text = render_known_issues(
        matches, running_kernel=getattr(getattr(ctx, "bundle", None),
                                        "kernel_version", "") or "")
    ids = ", ".join(f"#{m['id']}" for m in matches)
    ctx.log("[4/5]", f"known issues: {len(matches)} match(es) ({ids})")


@register("post", order=5,
          description="attach the known-issue recall trace to the result/report")
def known_issues_trace(ctx) -> None:
    meta = getattr(ctx, "known_issues_meta", None)
    if not isinstance(ctx.result, dict) or not meta \
            or meta.get("status") == "disabled":
        return
    meta = dict(meta)
    usage = ctx.result.get("known_issue_usage")
    if isinstance(usage, list):
        meta["usage"] = [u for u in usage if isinstance(u, dict)]
        _feedback_usage(meta.get("store"), meta["usage"])
    ctx.result["known_issues"] = meta
