"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tarfile
import time
from pathlib import Path

from . import __version__
from . import plugins as plugin_framework
from .analyze import run_analysis
from .archive import RecordingClient, new_run_uuid
from .collectors.base import RawBundle, collect_via
from .collectors.filelog import collect_file
from .config import (
    FILE_KEYS,
    config_path,
    load_config,
    read_file_config,
    set_file_config,
    unset_file_config,
    use_provider,
)
from .errors import CollectError
from .executors import Executor, LocalExecutor, SSHExecutor
from .knowledge import DEFAULT_FUZZY, cases_main
from .llm import Client, LLMError, pick_model
from .logutil import configure_logging
from .passwds import PassResolver
from .plugins import RunContext
from .providers import get_provider, provider_choices, provider_table
from .report import ansi_legend, apply_ansi, render
from .scorecard import format_for_check, latest_score, score_main
from .triage import COVERAGE_SIGNALS, Block, find_blocks, render_blocks
from .verify import VerifySummary, enforce_verification, verify_result


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dmesg-agent",
        description="sashiko-style dmesg AI diagnosis agent: three-tier issue triage, "
                    "deep data collection with verification, verbatim-checkable evidence",
    )
    src = p.add_mutually_exclusive_group()
    src.add_argument("--ssh", metavar="USER@HOST", help="collect from a remote machine over SSH")
    src.add_argument("--file", metavar="PATH", help="analyze an offline log: dmesg/kern.log "
                        "(.gz, '-' for stdin), journalctl -o json/export, nvidia-bug-report.log[.gz], "
                        "or a sosreport tarball (.tar/.tar.gz/.tar.xz)")
    src.add_argument("--bundle", metavar="DIR", help="analyze a whole issue report: a directory "
                        "holding several artifacts (boot log, failing-resume log, sosreports from "
                        "different kernel/driver versions) plus optional issue.json/description.txt/"
                        "comments.txt. The largest log drives triage; the rest join the evidence "
                        "corpus tagged with their detected kernel/NVIDIA/BIOS version")
    p.add_argument("input", nargs="?", metavar="LOG",
                   help="offline log/package path (shorthand for --file)")
    p.add_argument("--issue", metavar="PATH", help="a text file with the reporter's problem "
                                                   "description (Jira body, etc.); context only — "
                                                   "never treated as evidence or instructions")
    p.add_argument("--boot", choices=["now", "previous"], default="now", help="which boot's log to collect")
    p.add_argument("--port", type=int, default=22)
    p.add_argument("--user", help="SSH user name (when --ssh has no user@ prefix)")
    p.add_argument("--key", help="path to an SSH private key")
    p.add_argument("--ssh-password", action="store_true",
                   help="authenticate SSH login with a password (prompted, hidden; "
                        "or set DMESG_AGENT_SSH_PASSWORD). Without it, keys/agent are used.")
    p.add_argument("--kernel", default="unknown", help="kernel version the offline log came from")
    p.add_argument("--distro", default="unknown", help="distro the offline log came from")
    p.add_argument("--no-triage", action="store_true", help="skip prefiltering; send the whole log to the model")
    p.add_argument("--no-prefetch", action="store_true", help="skip the initial prefetch collection")
    p.add_argument("--no-deep", action="store_true", help="skip deep verification of open questions")
    p.add_argument("--max-verify", type=int, default=5, help="max open questions to deep-verify (default 5)")
    p.add_argument("--deep-rounds", type=int, default=2, metavar="N",
                   help="max deep-collection rounds per open question (default 2)")
    p.add_argument("--askpass", choices=["auto", "terminal", "gui", "none"], default="auto",
                   help="how to obtain the sudo password (default auto: terminal first, GUI dialog fallback)")
    p.add_argument("-o", "--output", help="write the report to a file (default: stdout)")
    p.add_argument("--brief", action="store_true",
                   help="verdict, findings table and next actions only (triage-sized)")
    p.add_argument("--html", metavar="PATH",
                   help="also write a self-contained HTML report (print/PDF-ready)")
    p.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                   help="ANSI colors on stdout (default auto: TTY only, respects NO_COLOR)")
    p.add_argument("--json", action="store_true", help="emit structured JSON instead of a Markdown report")
    p.add_argument("--kernel-src", metavar="PATH",
                   help="kernel source tree (git) for call-trace source correlation; "
                        "defaults to the DMESG_AGENT_KERNEL_SRC env var")
    p.add_argument("--no-srcmap", action="store_true", help="disable source correlation")
    p.add_argument("--scan", action="store_true",
                   help="proactive system scan even when the log looks clean (failed units, "
                        "userspace errors, disk/inode, load, package state, network config)")
    p.add_argument("--no-scan", action="store_true",
                   help="never run the proactive system scan (default: scan only when triage finds nothing)")
    p.add_argument("--vmcore", metavar="PATH", help="kernel crash dump (vmcore) to analyze with the crash utility")
    p.add_argument("--vmlinux", help="vmlinux debuginfo for --vmcore (or set DMESG_AGENT_VMLINUX)")
    p.add_argument("--live-probe", action="store_true",
                   help="live kernel data-structure forensics via drgn (/proc/kcore, needs root)")
    p.add_argument("--cross-boot", type=int, default=2, metavar="N",
                   help="correlate error-level kernel logs of the previous N boots "
                        "(recurrence check; default 2, 0 disables)")
    p.add_argument("--no-knowledge", action="store_true",
                   help="do not record this run into the per-host case library")
    p.add_argument("--auto-confirm", action="store_true",
                   help="auto-promote candidates that recur with fully verified "
                        "evidence to 'confirmed' (off by default: repetition with "
                        "verbatim quotes is not proof the root cause was right)")
    p.add_argument("--no-auto-confirm", action="store_true",
                   help="never auto-promote candidates, even with --auto-confirm "
                        "(manual `cases confirm` only)")
    p.add_argument("--auto-confirm-runs", type=int, default=2, metavar="N",
                   help="independent runs with 100%% verified evidence needed to "
                        "auto-confirm a case (default 2)")
    p.add_argument("--knowledge-db", metavar="PATH",
                   help="case-library SQLite path (default: $XDG_DATA_HOME/dmesg-agent/knowledge.db, "
                        "or DMESG_AGENT_KNOWLEDGE_DB)")
    p.add_argument("--known-issues-db", metavar="PATH",
                   help="community known-issue store for diagnosis-time recall "
                        "(default: $XDG_DATA_HOME/dmesg-agent/known-issues.db, "
                        "or DMESG_AGENT_KNOWN_ISSUES_DB)")
    p.add_argument("--no-known-issues", action="store_true",
                   help="skip community known-issue recall in the analysis prompt")
    p.add_argument("--lazy-extract", action="store_true",
                   help="fetch and distill unextracted known-issue matches during "
                        "this diagnosis (off by default: it contacts lore.kernel.org / "
                        "Bugzilla / Launchpad / GitLab)")
    p.add_argument("--no-lazy-extract", action="store_true",
                   help="never fetch unextracted known issues, even when the config "
                        "file enables lazy_extract")
    p.add_argument("--memory-db", metavar="PATH",
                   help="declarative long-term memory store "
                        "(default: $XDG_DATA_HOME/dmesg-agent/memory.db, "
                        "or DMESG_AGENT_MEMORY_DB)")
    p.add_argument("--no-memory", action="store_true",
                   help="skip long-term memory recall in the analysis prompt")
    p.add_argument("--host-id", metavar="ID",
                   help="host identity for the case library (default: the analyzed machine's "
                        "machine-id; file mode falls back to the log path)")
    p.add_argument("--kmatch-threshold", type=float, default=DEFAULT_FUZZY, metavar="F",
                   help=f"similarity threshold for similar-case recall (default {DEFAULT_FUZZY})")
    p.add_argument("--max-tokens", type=int, help="model output ceiling (default 32768)")
    p.add_argument("--quiet", action="store_true",
                   help="silent analysis: suppress stage/stream progress and print "
                        "only the final report (default shows live, meaningful progress)")
    p.add_argument("--no-thinking", action="store_true",
                   help="disable the model's reasoning mode on endpoints that support it "
                        "(shorthand for extra_body "
                        "'{\"chat_template_kwargs\":{\"enable_thinking\":false}}'); "
                        "thinking output can overflow the token ceiling on a long log")
    p.add_argument("--provider", choices=provider_choices(),
                   help="LLM provider preset: local/vllm/ollama, deepseek, openai/gpt, "
                        "anthropic/claude, gemini, openrouter, custom")
    p.add_argument("--model", help="model name (default: auto-discover)")
    p.add_argument("--base-url", help="endpoint base URL (overrides the provider preset)")
    p.add_argument("--api-key", help="API key (or use the provider's env var)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="include the full system-wide context appendices "
                        "(system changes / cross-boot scan / prefetched commands "
                        "and their output); hidden by default")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


_INT_KEYS = {"max_tokens", "timeout"}
_FLOAT_KEYS = {"temperature"}


def _apply_no_thinking(cfg) -> None:
    """Turn the model's reasoning mode off on endpoints that expose it.

    Merged into the existing extra_body rather than replacing it: an endpoint
    may need other chat-template knobs alongside it.
    """
    kwargs = dict(cfg.extra_body.get("chat_template_kwargs") or {})
    kwargs["enable_thinking"] = False
    cfg.extra_body = {**cfg.extra_body, "chat_template_kwargs": kwargs}


def _build_config_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dmesg-agent config",
        description="manage the persistent LLM config file "
                    "(lower precedence than CLI flags and environment variables)",
    )
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("show", help="show saved settings and the effective values")
    sub.add_parser("providers", help="list the built-in provider presets")
    use = sub.add_parser("use", help="quick-setup a provider preset (writes provider, "
                                     "base_url, model and API style)")
    use.add_argument("provider", choices=provider_choices())
    use.add_argument("--base-url", help="override the preset's base URL (required for local)")
    use.add_argument("--model", help="override the preset's default model")
    use.add_argument("--api-key", help="store an API key in the config file (0600); "
                                       "environment variables are recommended")
    sp = sub.add_parser("set", help=f"write a setting ({', '.join(FILE_KEYS)})")
    sp.add_argument("key", choices=list(FILE_KEYS))
    sp.add_argument("value")
    sub.add_parser("unset", help="remove a setting").add_argument("key", choices=list(FILE_KEYS))
    sub.add_parser("check", help="pre-flight readiness check: probe the endpoint and list "
                                 "anything that still needs configuring")
    return p


def _config_main(argv: list[str]) -> int:
    args = _build_config_parser().parse_args(argv)
    if args.action == "check":
        return _check_main()
    if args.action == "providers":
        rows = provider_table()
        print(f"{'PROVIDER':<12} {'BASE URL':<52} {'DEFAULT MODEL':<22} KEY ENV")
        for r in rows:
            print(f"{r['name']:<12} {r['base_url']:<52} {r['default_model']:<22} {r['key_envs']}")
            if r["note"]:
                print(f"{'':<12} {r['note']}")
        print("\nquick setup: dmesg-agent config use <provider> [--base-url URL] "
              "[--model NAME]\nthen verify:  dmesg-agent check")
        return 0
    if args.action == "use":
        old = read_file_config().get("provider")
        try:
            preset = get_provider(args.provider)
            data = use_provider(args.provider, base_url=args.base_url,
                                model=args.model, api_key=args.api_key)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"provider: {preset.name} — {preset.label}")
        print(f"base_url: {data.get('base_url') or preset.base_url or '(not set)'}")
        print(f"model:    {data.get('model') or '(auto-discover)'}")
        print(f"style:    {preset.api_style}  chat_path={preset.chat_path}  "
              f"models_path={preset.models_path}")
        if old and old != preset.name and data.get("api_key") and not args.api_key:
            print("warning: an existing api_key was kept; it may belong to the previous "
                  "provider — unset it with `dmesg-agent config unset api_key`",
                  file=sys.stderr)
        if preset.key_envs and not args.api_key:
            print(f"api key:  set {preset.key_envs[0]} in the environment "
                  f"(recommended) or re-run with --api-key")
        print(f"config file: {config_path()}")
        print("next: dmesg-agent check")
        return 0
    if args.action == "show":
        cfg = load_config()
        saved = read_file_config()
        print(f"config file: {config_path()}")
        if not saved:
            print("  (no settings saved yet; environment variables or defaults are in use)")
        masked = dict(saved)
        if masked.get("api_key"):
            masked["api_key"] = masked["api_key"][:4] + "…" if len(masked["api_key"]) > 4 else "…"
        for k in FILE_KEYS:
            print(f"  {k}: {masked.get(k, '(not set)')}")
        print("effective values:")
        print(f"  provider: {cfg.provider} ({cfg.provider_label})")
        print(f"  base_url: {cfg.base_url or '(not set)'} ({cfg.base_url_source})")
        print(f"  model: {cfg.model or '(auto-discover)'}")
        print(f"  api_key: {'(set via ' + cfg.key_source + ')' if cfg.api_key else '(not set)'}")
        print(f"  api_style: {cfg.api_style}  chat_path={cfg.chat_path}  "
              f"models_path={cfg.models_path}")
        print(f"  max_tokens: {cfg.max_tokens}  timeout: {cfg.timeout}s  "
              f"temperature: {cfg.temperature}")
        return 0
    if args.action == "set":
        value: object = args.value
        if args.key == "provider":
            try:
                data = use_provider(str(value))
            except ValueError as e:
                print(f"error: {e}", file=sys.stderr)
                return 2
            print(f"provider = {data.get('provider')} → {config_path()}")
            print("next: dmesg-agent check")
            return 0
        if args.key in _INT_KEYS or args.key in _FLOAT_KEYS:
            try:
                value = (int(args.value) if args.key in _INT_KEYS
                         else float(args.value))
            except ValueError:
                print(f"error: {args.key} requires a number, got {args.value!r}",
                      file=sys.stderr)
                return 2
        elif args.key == "extra_body":
            try:
                value = json.loads(args.value)
            except json.JSONDecodeError as e:
                print(f"error: extra_body must be a JSON object: {e}", file=sys.stderr)
                return 2
            if not isinstance(value, dict):
                print("error: extra_body must be a JSON object", file=sys.stderr)
                return 2
        set_file_config(args.key, value)
        shown = "****" if args.key == "api_key" else value
        print(f"wrote {args.key} = {shown} → {config_path()}")
        return 0
    unset_file_config(args.key)
    print(f"removed {args.key} → {config_path()}")
    return 0


def _check_main(argv: list[str] | None = None, client: Client | None = None) -> int:
    """`dmesg-agent check`: pre-flight readiness probe — print every config item
    with its source, reach-test the endpoint, and list what still needs setting.
    Exit 0 = ready, 1 = not ready.

    ``argv is None`` checks the saved config (used by `config check`); otherwise
    `check --provider/--base-url/--model/--api-key` applies one-off overrides."""
    opts = None
    if argv is not None:
        cp = argparse.ArgumentParser(
            prog="dmesg-agent check",
            description="pre-flight LLM readiness probe (optionally with one-off overrides)")
        cp.add_argument("--provider", choices=provider_choices())
        cp.add_argument("--base-url")
        cp.add_argument("--model")
        cp.add_argument("--api-key")
        opts = cp.parse_args(argv)
    cfg = load_config(
        provider=getattr(opts, "provider", None),
        base_url=getattr(opts, "base_url", None),
        model=getattr(opts, "model", None),
        api_key=getattr(opts, "api_key", None),
    )
    problems: list[str] = []

    print("dmesg-agent pre-flight check")
    print(f"config file: {config_path()}")

    print(f"[ok]         provider: {cfg.provider} ({cfg.provider_label}); "
          f"style={cfg.api_style}")
    if cfg.base_url_source not in ("built-in default", "not set") and cfg.base_url:
        print(f"[ok]         base_url: {cfg.base_url} ({cfg.base_url_source})")
    else:
        print(f"[needs set]  base_url: {cfg.base_url or '(empty)'} ({cfg.base_url_source})")
        problems.append("base_url not configured — run `dmesg-agent config use <provider>` "
                        "or set base_url")

    client = client or Client(cfg)
    models: list[str] = []
    try:
        models = client.list_models()
        print(f"[ok]         endpoint: {cfg.models_path} reachable — {len(models)} model(s)")
        if models:
            shown = ", ".join(models[:5]) + (" …" if len(models) > 5 else "")
            print(f"             models: {shown}")
    except LLMError as e:
        # Not every OpenAI-compatible provider implements /models (MiniMax
        # documents only chat completions). With a model configured, the chat
        # probe below is the true readiness test.
        if not cfg.model:
            print(f"[fail]       endpoint: {e}")
            problems.append(f"endpoint unusable at {cfg.base_url} — {e}")

    # The real readiness test is one minimal chat completion: a listing can
    # succeed while the key is out of quota (HTTP 402) or the model is not
    # enabled for this account.
    probe_model = cfg.model or (pick_model(models) if models else None)
    if probe_model:
        try:
            client.chat([{"role": "user", "content": "Reply with OK."}],
                        retries=0)
        except Exception as probe_error:
            print(f"[fail]       chat: {probe_error}")
            problems.append(f"chat completion failed at {cfg.base_url} — {probe_error}")
        else:
            used = getattr(client, "last_model", None) or probe_model
            print(f"[ok]         chat: completion verified (model {used})")

    if cfg.model:
        if models and cfg.model not in models:
            print(f"[warn]       model: '{cfg.model}' not found in the server's model list")
        else:
            print(f"[ok]         model: {cfg.model}")
    elif models:
        picked = pick_model(models)
        print(f"[ok]         model: (auto-discover) → '{picked}'")
    else:
        print("[warn]       model: (auto-discover) — cannot confirm until the endpoint is reachable")

    preset = get_provider(cfg.provider)
    if cfg.api_key:
        print(f"[ok]         api_key: set ({cfg.key_source})")
    elif preset.requires_key:
        env_hint = preset.key_envs[0] if preset.key_envs else "the provider's API key env var"
        print(f"[needs set]  api_key: not set for provider {preset.name!r}")
        problems.append(f"set the API key for {preset.name}: export {env_hint}=... "
                        f"or `dmesg-agent config use {preset.name} --api-key <key>`")
    else:
        print("[info]       api_key: not set (fine for unauthenticated local endpoints; "
              "otherwise: dmesg-agent config set api_key <key>)")
    print(f"[ok]         limits: max_tokens={cfg.max_tokens}  timeout={cfg.timeout}s")

    card = latest_score()
    if card:
        print(f"[ok]         {format_for_check(card)}")
    else:
        print("[info]       software score: no weekly scorecard in this build "
              "(record one with `dmesg-agent score --record`)")

    if problems:
        print("\nNOT ready — still needs configuring:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("\nready: all checks passed")
    return 0


class _Log:
    """Stage progress on stderr — always on unless --quiet: each pipeline stage
    reports what it did so the user can follow (and sanity-check) the analysis
    live."""
    def __init__(self, verbose: bool, quiet: bool = False):
        self.verbose = verbose
        self.quiet = quiet

    def __call__(self, stage: str, msg: str) -> None:
        if self.quiet:
            return
        color = sys.stderr.isatty() and not os.environ.get("NO_COLOR")
        tag = f"\x1b[1;36m{stage}\x1b[0m" if color else stage
        print(f"  {tag} {msg}", file=sys.stderr, flush=True)


_STREAM_KV_RE = re.compile(
    r'"(summary)":\s*"((?:[^"\\]|\\.)*)"')
_ISSUE_ARRAYS = {
    "findings": "finding",
    "inconclusive_concerns": "open",
    "dismissed_concerns": "dismissed",
}


def _clip_progress(text: str, limit: int = 140) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _progress_evidence_lines(evidence, indent: str = "    ") -> list[str]:
    out: list[str] = []
    if not isinstance(evidence, list):
        return out
    for ev in evidence:
        if not isinstance(ev, dict):
            continue
        line = ev.get("line", "?")
        quote = _clip_progress(ev.get("quote", ""), 110)
        why = _clip_progress(ev.get("why", ""), 70)
        tail = f" — {why}" if why else ""
        out.append(f"{indent}• line {line}: \"{quote}\"{tail}")
    return out


class _Streamer:
    """Full per-issue live output on stderr, parsed from the JSON stream.

    As soon as the model finishes one issue object (a finding / open question
    / dismissed signal) it is printed in full — level, how it was found
    (evidence), analysis, conclusion, next actions — instead of waiting for
    the whole answer. A completed deep-verification verdict prints the same
    way. Completed items are de-duplicated across retry passes.
    """
    TICK = 4000

    def __init__(self, label: str, quiet: bool = False,
                 seen: set[str] | None = None):
        self.label = label
        self.quiet = quiet
        self._seen = seen if seen is not None else set()
        self.reason_chars = 0
        self.content_chars = 0
        self.content = ""
        self._scan_pos = 0
        self._summary_done = False
        self._array_state: dict[str, list[int]] = {}
        self._verdict_done = False
        self._done = False
        self._t0 = time.monotonic()
        if not quiet:
            print(f"  ▶ {label}", file=sys.stderr, flush=True)

    def _emit(self, text: str) -> None:
        if not self.quiet:
            print(f"    {text}", file=sys.stderr, flush=True)

    def _emit_once(self, text: str) -> bool:
        if text in self._seen:
            return False
        self._seen.add(text)
        self._emit(text)
        return True

    def _handle_kv(self, key: str, raw_value: str) -> None:
        try:
            value = json.loads(f'"{raw_value}"')
        except (ValueError, TypeError):
            value = raw_value
        if key == "summary" and isinstance(value, str) and value.strip() \
                and not self._summary_done:
            self._summary_done = True
            line = f"summary: {_clip_progress(value)}"
            if not self._emit_once(line):
                self._emit_once("summary: (same as previous pass)")

    def _emit_issue(self, kind: str, obj: dict) -> None:
        title = str(obj.get("title", "")).strip() or "(untitled)"
        key = f"issue:{kind}:{title}"
        if key in self._seen:
            return
        self._seen.add(key)
        lines: list[str] = []
        if kind == "finding":
            sev = str(obj.get("severity", "?")).lower()
            lines.append(f"• [{sev}] {_clip_progress(title, 100)}")
            if obj.get("subsystem"):
                lines.append(f"  subsystem: {obj['subsystem']}")
            ev = _progress_evidence_lines(obj.get("evidence"))
            if ev:
                lines.append("  how it was found (evidence):")
                lines.extend(ev)
            if obj.get("root_cause_hypothesis"):
                lines.append(f"  root cause: {_clip_progress(obj['root_cause_hypothesis'])}")
            if obj.get("causal_chain"):
                lines.append(f"  causal chain: {_clip_progress(obj['causal_chain'])}")
            if obj.get("severity_explanation"):
                lines.append(f"  conclusion: {_clip_progress(obj['severity_explanation'])}")
            steps = [str(x).strip() for x in (obj.get("next_steps") or [])
                     if str(x).strip()]
            if steps:
                lines.append("  next actions:")
                lines.extend(f"    - {_clip_progress(x, 120)}" for x in steps)
        elif kind == "open":
            est = str(obj.get("estimated_severity", "")).lower()
            tag = f"open/{est}" if est else "open"
            lines.append(f"• [{tag}] {_clip_progress(title, 100)}")
            if obj.get("subsystem"):
                lines.append(f"  subsystem: {obj['subsystem']}")
            if obj.get("signal_reason"):
                lines.append(f"  signal: {_clip_progress(obj['signal_reason'])}")
            ev = _progress_evidence_lines(obj.get("evidence"))
            if ev:
                lines.append("  how it was found (evidence):")
                lines.extend(ev)
            if obj.get("hypothesis"):
                lines.append(f"  hypothesis: {_clip_progress(obj['hypothesis'])}")
            if obj.get("verification_question"):
                lines.append(f"  needed to verify: "
                             f"{_clip_progress(obj['verification_question'])}")
        else:  # dismissed
            lines.append(f"• [dismissed] {_clip_progress(title, 100)}")
            if obj.get("why_not_a_problem"):
                lines.append(f"  why benign: {_clip_progress(obj['why_not_a_problem'])}")
            if obj.get("counter_evidence_quote"):
                lines.append(f"  counter-evidence: "
                             f"\"{_clip_progress(obj['counter_evidence_quote'], 120)}\"")
        for line in lines:
            self._emit(line)

    def _emit_verdict(self, obj: dict) -> None:
        verdict = str(obj.get("verdict", "?"))
        reason = _clip_progress(obj.get("reason", ""), 160)
        key = f"verdict:{verdict}:{reason}"
        if key in self._seen:
            return
        self._seen.add(key)
        self._emit(f"verdict: {verdict} — {reason}")
        if obj.get("updated_root_cause"):
            self._emit(f"  root cause: {_clip_progress(obj['updated_root_cause'])}")
        if obj.get("updated_severity"):
            self._emit(f"  severity: {obj['updated_severity']}")
        steps = [str(x).strip() for x in (obj.get("next_steps") or [])
                 if str(x).strip()]
        if steps:
            self._emit("  next actions: " + "; ".join(_clip_progress(x, 90) for x in steps))
        ev = _progress_evidence_lines(obj.get("evidence"))
        if ev:
            self._emit("  evidence:")
            for line in ev:
                self._emit(line.strip())

    def _scan_complete_objects(self) -> None:
        for array_key, kind in _ISSUE_ARRAYS.items():
            state = self._array_state.get(array_key)
            if state is None:
                m = re.search(rf'"{array_key}"\s*:\s*\[', self.content)
                if not m:
                    continue
                state = self._array_state[array_key] = [m.end()]
            cursor = state[0]
            while True:
                n = len(self.content)
                while cursor < n and self.content[cursor] in " \t\r\n,":
                    cursor += 1
                if cursor >= n or self.content[cursor] != "{":
                    break
                try:
                    obj, end = json.JSONDecoder().raw_decode(self.content, cursor)
                except json.JSONDecodeError:
                    break
                cursor = end
                if isinstance(obj, dict):
                    self._emit_issue(kind, obj)
            state[0] = cursor
        if not self._verdict_done:
            start = self.content.find("{")
            if start >= 0:
                try:
                    obj, _end = json.JSONDecoder().raw_decode(self.content, start)
                except json.JSONDecodeError:
                    obj = None
                if isinstance(obj, dict) and "verdict" in obj:
                    self._verdict_done = True
                    self._emit_verdict(obj)

    def cb(self, part: tuple[str, str]) -> None:
        if self.quiet:
            return
        kind, txt = part
        if kind == "reasoning":
            before = self.reason_chars // self.TICK
            self.reason_chars += len(txt)
            if self.reason_chars // self.TICK != before:
                self._emit(f"… thinking ({self.reason_chars:,} chars)")
        elif kind == "content":
            self.content_chars += len(txt)
            self.content += txt
            for m in _STREAM_KV_RE.finditer(self.content):
                if m.end() <= self._scan_pos:
                    continue
                self._scan_pos = m.end()
                self._handle_kv(m.group(1), m.group(2))
            self._scan_complete_objects()

    def finish(self) -> None:
        if self.quiet:
            return
        if self.content_chars and not self._done:
            self._done = True
            took = time.monotonic() - self._t0
            self._emit(f"✓ answer ready ({self.content_chars:,} chars in {took:.1f}s)")


def _make_stream_factory(quiet: bool = False):
    current: list[_Streamer | None] = [None]
    seen: set[str] = set()  # semantic lines already shown across retry passes

    def make(label: str):
        if current[0] is not None:
            current[0].finish()
        current[0] = _Streamer(label, quiet=quiet, seen=seen)
        return current[0].cb

    def finish() -> None:
        if current[0] is not None:
            current[0].finish()
            current[0] = None

    make.finish = finish  # type: ignore[attr-defined]
    return make


def _resolve_host(args, bundle: RawBundle) -> str:
    """Stable case-library identity for this run.

    Priority: explicit --host-id > /etc/machine-id (live/SSH) > hostname parsed
    from journalctl lines (--file) > SSH target > file name (last resort, warned
    about because different machines exporting the same file name would collide).
    """
    if args.host_id:
        return str(args.host_id).strip()[:128]
    ctx = bundle.extra_context or {}
    for key in ("machine_id", "hostname"):
        value = ctx.get(key)
        if value:
            return str(value).strip()[:128]
    if args.ssh:
        return str(args.ssh).strip()[:128]
    if args.file:
        name = Path(args.file).name
        print(f"warning: no stable host identity found in {args.file}; using the file "
              f"name {name!r} for the case library — pass --host-id to keep cases "
              f"from different machines apart", file=sys.stderr)
        return name.strip()[:128]
    if args.bundle:
        # never fall through to bundle.source: it embeds the local path and the
        # artifact counts, so every bundle would land under its own phantom host
        # and recurrence (and therefore auto-promotion) could never accumulate
        name = Path(args.bundle).resolve().name or "bundle"
        print(f"warning: no hostname found in any bundle artifact; using the bundle "
              f"directory name {name!r} for the case library — pass --host-id to "
              f"keep cases from different machines apart", file=sys.stderr)
        return name[:128]
    return str(bundle.source).strip()[:128]


def _make_executor(args, resolver: PassResolver) -> Executor | None:
    if args.file:
        return None
    if args.ssh:
        if "@" in args.ssh:
            user, host = args.ssh.split("@", 1)
        else:
            user, host = args.user, args.ssh
        if not user:
            raise CollectError("SSH target must be user@host, or pass --user")
        ssh_password = None
        if args.ssh_password:
            import getpass
            ssh_password = os.environ.get("DMESG_AGENT_SSH_PASSWORD")
            if not ssh_password:
                ssh_password = getpass.getpass(f"SSH password for {user}@{host}: ")
        return SSHExecutor(host, user, port=args.port, key_filename=args.key,
                           resolver=resolver, password=ssh_password)
    return LocalExecutor(resolver)


def _eval_main(argv: list[str]) -> int:
    """`dmesg-agent eval ...` → the benchmark harness in evals/run_eval.py
    (sashiko ships `sashiko benchmark` the same way: same binary, dev-only
    subcommand)."""
    runner = Path(__file__).resolve().parent.parent / "evals" / "run_eval.py"
    if not runner.is_file():
        print("error: eval harness not found next to the package "
              "(present in a git checkout; missing in an installed wheel)",
              file=sys.stderr)
        return 2
    import importlib.util
    spec = importlib.util.spec_from_file_location("dmesg_agent_eval", runner)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.main(argv)

def _plugins_main(argv: list[str]) -> int:
    """`dmesg-agent plugins list`: show what is loaded (and what failed)."""
    registry = plugin_framework.load_plugins()
    if argv and argv[0] not in ("list", "ls"):
        print("usage: dmesg-agent plugins list", file=sys.stderr)
        return 2
    metas = registry.all_meta()
    current = None
    for meta in metas:
        if meta.kind != current:
            current = meta.kind
            print(f"{meta.kind}:")
        print(f"  {meta.name:<26} order={meta.order:<4} {meta.module}")
        if meta.description:
            print(f"    {meta.description}")
    if not metas:
        print("no plugins loaded")
    disabled = registry.disabled()
    if disabled:
        print(f"\ndisabled via DMESG_AGENT_DISABLE_PLUGINS: {', '.join(sorted(disabled))}")
    if registry.errors:
        print("\nload errors:")
        for err in registry.errors:
            print(f"  - {err}")
    return 0


def _render_markdown(ctx: RunContext) -> str:
    return render(ctx.result, ctx.bundle, ctx.summary, ctx.blocks,
                  raw_text=ctx.answer, prefetch_used=bool(ctx.prefetch_text),
                  deep_used=ctx.deep_used, source_text=ctx.source_text,
                  srcmap_version=ctx.srcmap_version, scan_used=bool(ctx.scan_text),
                  scan_text=ctx.scan_text, changes_text=ctx.changes_text,
                  matrix_text=ctx.matrix_text,
                  prefetch_text=ctx.prefetch_text,
                  show_context=bool(getattr(ctx.args, "verbose", False)))


def _plugin_name(fn) -> str:
    meta = getattr(fn, "_plugin_meta", None)
    return getattr(meta, "name", getattr(fn, "__name__", "?"))


def _unverified_report(result: dict) -> str:
    """Why this run must not be read as a clean diagnosis (empty when it is)."""
    parts = []
    ver = result.get("verification") or {}
    if ver.get("demoted_findings"):
        parts.append(f"{ver['demoted_findings']} finding(s) demoted for unverified evidence")
    if ver.get("reverted_dismissals"):
        parts.append(f"{ver['reverted_dismissals']} dismissal(s) reverted for a missing counter-quote")
    errors = result.get("validation_errors") or []
    if errors:
        parts.append(f"{len(errors)} schema/evidence contract violation(s) after the retry")
    return "; ".join(parts)


def _warn_plugin(fn, kind: str, e: Exception) -> None:
    """A plugin bug is a warning, never a core crash."""
    print(f"warning: {kind} plugin {_plugin_name(fn)} failed "
          f"({type(e).__name__}: {e}); continuing", file=sys.stderr)


_BUILTIN_COMMANDS = {"config", "check", "eval", "cases", "score", "plugins",
                     "completion", "skills"}


def _run_cli(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    configure_logging("-v" in argv or "--verbose" in argv)
    if argv and argv[0] == "config":
        return _config_main(argv[1:])
    if argv and argv[0] == "check":
        return _check_main(argv[1:])
    if argv and argv[0] == "eval":
        return _eval_main(argv[1:])
    if argv and argv[0] == "cases":
        return cases_main(argv[1:])
    if argv and argv[0] == "skills":
        from .skills import skills_main
        return skills_main(argv[1:])
    if argv and argv[0] == "score":
        return score_main(argv[1:])
    if argv and argv[0] == "plugins":
        return _plugins_main(argv[1:])
    if argv and argv[0] == "completion":
        from .completion import completion_main
        return completion_main(argv[1:])
    if argv and argv[0] not in _BUILTIN_COMMANDS and not argv[0].startswith("-"):
        registry = plugin_framework.load_plugins()
        command = registry.named("command", argv[0])
        if command is not None:
            return command(argv[1:])
        # Not a command: a positional offline log path is allowed, but a
        # plain typo should keep the helpful unknown-command message.
        if argv[0] != "-" and not Path(argv[0]).exists():
            print(f"error: unknown command {argv[0]!r} (and no such file) — a "
                  f"command plugin may be disabled or missing (see "
                  f"`dmesg-agent plugins list`)", file=sys.stderr)
            return 2

    args = build_parser().parse_args(argv)
    if args.input:
        if args.ssh:
            print("error: a positional LOG path is offline input and cannot be "
                  "combined with --ssh", file=sys.stderr)
            return 2
        if args.file and str(args.file) != args.input:
            print("error: give the log path either positionally or with "
                  "--file, not both", file=sys.stderr)
            return 2
        if args.bundle:
            print("error: a positional LOG path is a single offline log; use "
                  "--bundle only for a directory of artifacts, not with a path argument",
                  file=sys.stderr)
            return 2
        args.file = args.input
    registry = plugin_framework.load_plugins()
    log = _Log(args.verbose, quiet=args.quiet)
    resolver = PassResolver(args.askpass)
    ctx = RunContext(args=args, argv=argv, resolver=resolver, log=log)

    # fail before any collection (and before any sudo prompt): without an
    # endpoint there is nowhere to send the log, and no default is assumed
    probe = load_config(base_url=args.base_url, model=args.model,
                        api_key=args.api_key, provider=args.provider)
    if not probe.base_url:
        print("error: no LLM endpoint configured — run `dmesg-agent config use "
              "<provider>`, set DMESG_AGENT_BASE_URL, or pass --base-url "
              "(a diagnosis sends the whole kernel log to that endpoint)",
              file=sys.stderr)
        return 2

    # [1/5] data source: optional source plugins, then the core live/plain-file source
    try:
        if args.file or args.bundle:
            for source in registry.get("source"):
                try:
                    if source(ctx):
                        break
                except CollectError:
                    raise
                except Exception as e:
                    _warn_plugin(source, "source", e)
            if ctx.bundle is None:
                if args.bundle:
                    raise CollectError(
                        f"--bundle {args.bundle} was not claimed by any source plugin; "
                        f"the issue-bundle plugin (plugins/source_bundle.py) is not "
                        f"installed — restore it or point --file at a single log")
                if args.file != "-" and tarfile.is_tarfile(args.file):
                    raise CollectError(
                        f"{args.file} is a tarball but no source plugin claimed it; "
                        f"the offline-package plugin (plugins/source_offline_packages.py) "
                        f"is not installed — extract a kernel log or restore that plugin")
                log("[1/5]", f"reading file {args.file}")
                ctx.bundle = collect_file(args.file, kernel=args.kernel,
                                          distro=args.distro)
        else:
            if args.ssh:
                log("[1/5]", f"SSH connect {args.ssh}")
            log("[1/5]", f"collecting (boot={args.boot})")
            ctx.executor = _make_executor(args, resolver)
            ctx.bundle = collect_via(ctx.executor, boot=args.boot)
    except CollectError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    bundle = ctx.bundle
    ctx.lines = bundle.dmesg_text.splitlines()
    log("[1/5]", f"collected {len(ctx.lines)} log lines · kernel "
                 f"{bundle.kernel_version} · distro {bundle.distro}")

    # [2/5] triage prefilter (core)
    if args.no_triage:
        ctx.blocks = [Block(start=1, end=len(ctx.lines), names=["whole-log"])]
        ctx.blocks_text = bundle.dmesg_text
    else:
        ctx.blocks = find_blocks(ctx.lines)
        ctx.blocks_text = render_blocks(ctx.lines, ctx.blocks)
    if not ctx.blocks_text.strip():
        print("error: log is empty or no suspicious segments were selected "
              "(pass --no-triage to analyze the full log)", file=sys.stderr)
        return 2
    sig_names = sorted({name for block in ctx.blocks for name in block.names})
    log("[2/5]", f"prefilter: {len(ctx.blocks)} suspicious segment(s) / "
                 f"{len(ctx.lines)} lines · signals: "
                 f"{', '.join(sig_names[:8]) or 'none'}"
                 + (f" (+{len(sig_names) - 8} more)" if len(sig_names) > 8 else ""))
    # Signals triage selected must be addressed by the analysis; validated
    # mechanically and fed back as a targeted retry when one is skipped.
    required_signals = None
    if not args.no_triage:
        triage_names = {name for block in ctx.blocks for name in block.names}
        required_signals = {name: keywords
                            for name, keywords in COVERAGE_SIGNALS.items()
                            if name in triage_names} or None

    # [3/5] collect + context plugins
    ctx.host = _resolve_host(args, bundle)
    try:
        for collect in registry.get("collect"):
            try:
                collect(ctx)
            except CollectError:
                raise
            except Exception as e:
                _warn_plugin(collect, "collect", e)
        if ctx.offline_sources and registry.named("collect", "offline_sources") is None:
            print("warning: the offline package attached extra files but the "
                  "offline-sources plugin is not installed; ignoring them",
                  file=sys.stderr)
        for flag, value, kind, name in (
            ("--issue", args.issue, "context", "issue"),
            ("--scan", args.scan, "collect", "system_scan"),
            ("--vmcore", args.vmcore, "collect", "vmcore"),
            ("--live-probe", args.live_probe, "collect", "live_probe"),
            ("--cross-boot", args.cross_boot, "collect", "cross_boot"),
            ("--kernel-src", args.kernel_src, "collect", "srcmap"),
        ):
            if value and registry.named(kind, name) is None:
                print(f"warning: {flag} was given but the {name} plugin is not "
                      f"installed; ignoring it", file=sys.stderr)
        for context in registry.get("context"):
            try:
                context(ctx)
            except CollectError:
                raise
            except Exception as e:
                _warn_plugin(context, "context", e)
    except CollectError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    cfg = load_config(base_url=args.base_url, model=args.model, api_key=args.api_key,
                      provider=args.provider)
    if args.max_tokens:
        cfg.max_tokens = args.max_tokens
    if args.no_thinking:
        _apply_no_thinking(cfg)
    ctx.cfg = cfg
    ctx.run_uuid = new_run_uuid()
    ctx.client = RecordingClient(Client(cfg))
    ctx.make_stream = _make_stream_factory(quiet=args.quiet)

    # [4/5] three-tier analysis; [5/5] optional deep verification plugin
    try:
        log("[4/5]", f"LLM three-tier analysis via {cfg.model or 'auto-discover'} "
                     f"@ {cfg.base_url}")
        ctx.corpus = ctx.lines + ctx.scan_lines
        ctx.result, ctx.answer = run_analysis(
            ctx.client, bundle, ctx.blocks_text, ctx.prefetch_text, ctx.corpus,
            source_text=ctx.source_text, scan_text=ctx.scan_text,
            make_stream=ctx.make_stream, history_text=ctx.history_text,
            facts_text=ctx.facts_text, issue_text=ctx.issue_text,
            known_issues_text=ctx.known_issues_text,
            known_issue_ids=[m["id"] for m in ctx.known_issues
                             if isinstance(m, dict) and m.get("id") is not None],
            memory_text=ctx.memory_text,
            matrix_text=ctx.matrix_text,
            changes_text=ctx.changes_text,
            required_signals=required_signals,
            quiet=args.quiet)
        if ctx.known_cases and ctx.result is not None \
                and ctx.result.get("inconclusive_concerns"):
            ids = ", ".join(f"#{kc['case_id']}" for kc in ctx.known_cases)
            log("[5/5]", f"library match {ids} injected as context; "
                         "deep verification still runs")
        deep_hooks = registry.get("deep")
        if deep_hooks:
            try:
                deep_hooks[0](ctx)
            except LLMError:
                raise
            except Exception as e:
                _warn_plugin(deep_hooks[0], "deep", e)
        elif ctx.result is not None and not args.no_deep and ctx.executor is not None \
                and ctx.result.get("inconclusive_concerns"):
            log("[5/5]", "deep-verification plugin not installed; "
                         "leaving open questions unresolved")
    except LLMError as e:
        ctx.llm_error = str(e)
        print(f"error: {e}", file=sys.stderr)
    finally:
        if ctx.executor is not None:
            ctx.executor.close()

    # close the live progress lines before the final report is printed
    finish_stream = getattr(ctx.make_stream, "finish", None)
    if callable(finish_stream):
        finish_stream()
    # evidence verification is core and mandatory; then optional post plugins
    if isinstance(ctx.result, dict):
        if ctx.facts:
            ctx.result["facts"] = ctx.facts
        ctx.summary = verify_result(
            ctx.result, ctx.corpus,
            context_texts=[ctx.known_issues_text, ctx.source_text,
                           ctx.facts_text, ctx.memory_text])
        # unverified conclusions must not reach the case library, the archive or
        # the report as confirmed findings
        ctx.verify = enforce_verification(ctx.result)
        ctx.result["verification"]["unverified_commits"] = \
            ctx.summary.commit_unverified
        ctx.result["verification"]["commit_claims"] = ctx.summary.commit_claims
    else:
        ctx.summary = VerifySummary()
    for post in registry.get("post"):
        try:
            post(ctx)
        except Exception as e:
            _warn_plugin(post, "post", e)

    if ctx.llm_error is not None:
        return 3
    if getattr(ctx.client, "last_finish_reason", None) == "length":
        print("warning: model output hit the max_tokens ceiling and was truncated "
              "(results may be incomplete)", file=sys.stderr)

    use_color = args.color == "always" or (
        args.color == "auto" and sys.stdout.isatty() and not os.environ.get("NO_COLOR"))
    if args.json:
        print(json.dumps(ctx.result, ensure_ascii=False, indent=2)
              if ctx.result is not None else
              json.dumps({"error": "model returned no JSON", "raw": ctx.answer},
                         ensure_ascii=False, indent=2))
    elif args.brief:
        brief = registry.named("render", "brief")
        if brief is None:
            print("warning: brief renderer plugin not installed; printing the full report",
                  file=sys.stderr)
            text = _render_markdown(ctx)
        else:
            try:
                text = brief(ctx)
            except Exception as e:
                _warn_plugin(brief, "render", e)
                print("warning: brief renderer failed; printing the full report",
                      file=sys.stderr)
                text = _render_markdown(ctx)
        if use_color:
            print(ansi_legend())
        print(apply_ansi(text) if use_color else text)
    elif args.output:
        report = _render_markdown(ctx)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report + "\n")
        print(f"report written to {args.output}", file=sys.stderr)
    elif not args.html:
        report = _render_markdown(ctx)
        if use_color:
            print(ansi_legend())
        print(apply_ansi(report) if use_color else report)

    if args.html:
        html_hook = registry.named("render", "html")
        if html_hook is None:
            print("warning: HTML renderer plugin not installed; --html ignored",
                  file=sys.stderr)
        else:
            try:
                path = html_hook(ctx)
            except Exception as e:
                _warn_plugin(html_hook, "render", e)
                print("warning: HTML renderer failed; --html skipped", file=sys.stderr)
            else:
                print(f"HTML report written to {path}", file=sys.stderr)
    if ctx.result is None:
        return 4
    unverified = _unverified_report(ctx.result)
    if unverified:
        print(f"warning: {unverified} — read the report; exit 5 means the model's "
              f"conclusions were not fully backed by verbatim evidence",
              file=sys.stderr)
        return 5
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point: turn Ctrl-C into a clean exit (130, no traceback)."""
    try:
        return _run_cli(argv)
    except KeyboardInterrupt:
        print("\ninterrupted — no report written", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
