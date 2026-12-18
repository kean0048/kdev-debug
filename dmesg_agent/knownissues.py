"""Global known-issue knowledge base: community ground truth distilled to a
small, MMU-style three-level index.

    L1 subsystem    (storage / memory / gpu / ...)   from playbooks mapping
    L2 fault_class  (oom / nvme / ata / ...)          from triage signatures
    L3 fingerprint  (struct key: sig + dev + codes)   exact-match, then token sim

Storage is deliberately tiny: each record keeps the index (fingerprint + a
bounded token set), a one-line summary, and an external pointer (url /
message-id). The full thread / patch text is never stored. Duplicate sources
of the same fingerprint merge into one record with multiple URLs.

This module is core (the store + classifier); `dmesg-agent learn` (command
plugin) feeds it and `known_issue_lookup` (context plugin) queries it.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import DEFAULT_MATCH_WEIGHTS
from .knowledge import evidence_fingerprint, signature_hits
from .paths import data_dir
from .playbooks import SIGNATURE_TO_SUBSYSTEM, subsystems_from_text
from .templates import template_similarity, templates_from_lines

try:
    from . import _fast as _fast_mod
except Exception:  # extension not built: pure-Python scan still works
    _fast_mod = None
# Bound so tests can force the pure-Python scan for parity checking.
_gate_fast = _fast_mod.kb_gate if _fast_mod is not None else None

# Column orders for search_multi: the scan SELECT feeds the C gate (cheap
# columns only), the candidate SELECT feeds the scoring output.
_SCAN_COLS = ("id", "subsystem", "fault_class", "fingerprint",
              "tokens_json", "templates_json", "version_tag")
_FULL_COLS = ("id", "source", "source_id", "subsystem", "fault_class",
              "fingerprint", "tokens_json", "templates_json", "title",
              "symptom", "root_cause", "fix_json", "confidence", "extracted",
              "source_date", "version_tag", "status", "ingested_at",
              "urls_json", "log_snippets_json")

MAX_TOKENS = 40
TITLE_LEN = 140
ROOT_CAUSE_LEN = 200
# fix holds lookup pointers, never prose/comments: commit, source URL, bug id.
FIX_LIMITS = {"commit": 120, "url": 300, "bug": 40,
              "upgrade_to": 120, "workaround": 120}


# Control/terminal bytes have no business surviving into stored KB text: it is
# re-injected into prompts and reports, where ESC/C0 sequences could steer a
# terminal or fake prompt structure. Tab/newline/CR stay; the rest of C0 plus
# DEL becomes a space.
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean_text(value, limit: int) -> str:
    return _CTRL_RE.sub(" ", str(value or ""))[:limit]


def _sanitize_fix(fix: dict | None) -> dict:
    out: dict = {}
    for key, limit in FIX_LIMITS.items():
        if fix and fix.get(key):
            out[key] = _clean_text(fix[key], limit)
    return out

_LOG_RE = re.compile(r"\[\s*\d+\.\d+\]|^NVRM:| kernel: |^\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}")

# Quality gate: drop bulk review series cover letters and release announcements.
_RELEASE_RE = re.compile(
    r"^(?:re:\s*)?Linux \d+\.\d+(?:\.\d+)?(?:-rc\d+)?(?:\s+review)?\s*$", re.I)
_COVER_RE = re.compile(r"\b0+/\d+\b")  # [PATCH 0/2], [PATCH 6.12 000/816], …
_REJECT_RE = re.compile(
    r"\[(?:GIT\s+)?PULL\]|^(?:\[ANNOUNCE\]|FAILED: patch|Fwd:)|"
    r"\b(?:yocto|oe-core|scarthgap|linux-yocto|cve|digest)\b|"
    r"\bupdate(?:s)? to v?\d+\.\d+", re.I)
_CI_RE = re.compile(r"CI[.\s_-]?Hooks|CI=2EHooks|CI check|patchwork|series starting with", re.I)
_L1_PRIORITY = ("storage", "memory", "gpu", "hardware", "network", "usb",
                "thermal", "locking", "firmware", "power", "service",
                "userspace", "disk-space", "package", "net-config", "performance")
_SPECIFIC_RE = re.compile(
    r"\b(?:nvme|nvmet|ata\d*|sata|scsi|ext4|xfs|btrfs|amdgpu|nvidia|nvrm|"
    r"xhci|usb|iwlwifi|drm|block)\b", re.I)
_GENERIC_CLASSES = {"unclassified", "driver", "fault", "sanitizer", "warning"}


def is_noise_issue(title: str, body: str, classification: Classification) -> bool:
    """Reject mails that are not concrete issues.

    Filters seen on real lore searches: release announcements, stable-review
    cover letters (000/816), Yocto/OE version bumps, GIT PULL/ANNOUNCE mails,
    and pure discussion with no log line and only a generic signature. Specific
    patches / classified issues (nvme, ata, ext4, …) are kept.
    """
    t = (title or "").strip()
    if _RELEASE_RE.match(t) or _COVER_RE.search(t) or _REJECT_RE.search(t) \
            or _CI_RE.search(t):
        return True
    if not classification.has_log and classification.fault_class in _GENERIC_CLASSES:
        if _SPECIFIC_RE.search(t):
            return False
        core = classification.core or {}
        if not core.get("dev") and not core.get("codes"):
            return True
    return False


def series_key(title: str) -> str:
    """Normalize a patch-series title so v1/v2/v3 and Re: mails collapse.

    `[PATCH v3 1/2] nvmet-tcp: validate …` and `Re: [PATCH v2 2/2] nvmet-tcp:
    validate …` both map to `nvmet-tcp: validate …`.
    """
    s = (title or "").strip()
    s = re.sub(r"^(?:re:\s*)+", "", s, flags=re.I)
    while s.startswith("["):
        end = s.find("]")
        if end < 0:
            break
        s = s[end + 1:].lstrip()
    s = re.sub(r"^(?:v\d+\s+)?\d+/\d+\s*:?\s*", "", s, flags=re.I)
    return re.sub(r"\s+", " ", s).strip().lower()[:160]


@dataclass
class Classification:
    """Result of the deterministic tokenize→signature→subsystem→fingerprint rule."""
    subsystems: list[str]
    fault_classes: list[str]
    subsystem: str       # primary (first hit) for the L1 index
    fault_class: str     # primary for the L2 index
    fingerprint: str
    core: dict
    tokens: list[str]
    has_log: bool
    templates: list[str] = field(default_factory=list)


def _looks_like_log_line(line: str) -> bool:
    return bool(_LOG_RE.search(line or ""))


def classify_text(title: str, body: str = "") -> Classification:
    """Classify raw issue text using the SAME rules as diagnosis.

    Reuses `knowledge.evidence_fingerprint`, which runs triage SIGNATURES and
    the device/error-code extractors, so an ingested issue lands in exactly the
    same signature/fingerprint space a live dmesg does.
    """
    full = "\n".join(x for x in (title, body) if x)
    # one SIGNATURES pass feeds both the fingerprint and the L2 ordering
    hits = signature_hits(full)
    fp = evidence_fingerprint([full], hits=hits)
    core = fp.core or {}
    ordered = [name for _pos, name in hits]
    # Primary class follows the FIRST signal in the text (usually the subject /
    # first log line). A patch thread may quote an unrelated "Failed to start"
    # line later; that stays as a secondary label, not the primary class.
    fault_classes = ordered or list(core.get("sig") or [])
    sig_subs: list[str] = []
    for name in fault_classes:
        sub = SIGNATURE_TO_SUBSYSTEM.get(name)
        if sub and sub not in sig_subs:
            sig_subs.append(sub)
    # signature-derived subsystems are deterministic and win; keyword matching
    # is only a fallback for signature-less text (it is noisy: "link" matches
    # both network links and SATA links).
    if sig_subs:
        subs = sig_subs
    else:
        core_subs = [s for s in (core.get("subsystem") or []) if s != "misc"]
        subs = core_subs or sorted(subsystems_from_text(full))
    has_log = any(_looks_like_log_line(line) for line in (full or "").splitlines()[:200])
    # The message template is the stable signature across machines: a quoted
    # log line in a community report and the live dmesg line normalize to the
    # same template even though their titles and prose do not.
    log_lines = [line for line in (full or "").splitlines()
                 if _looks_like_log_line(line)][:400]
    templates = templates_from_lines(log_lines, cap=8)
    primary_sub = subs[0] if subs else "unclassified"
    primary_fc = fault_classes[0] if fault_classes else "unclassified"
    # A patch subject naming a concrete subsystem (nvmet, ata, ext4, …) is a
    # better L1 bucket than a generic quoted signature (hardware/service).
    title_subs = subsystems_from_text(title)
    if title_subs and primary_sub in ("unclassified", "hardware", "service",
                                      "disk-space", "userspace", "power"):
        chosen = min(title_subs, key=lambda s: _L1_PRIORITY.index(s)
                     if s in _L1_PRIORITY else 99)
        if chosen != primary_sub:
            primary_sub = chosen
            for name in fault_classes:
                if SIGNATURE_TO_SUBSYSTEM.get(name) == primary_sub:
                    primary_fc = name
                    break
            else:
                primary_fc = "unclassified"
    return Classification(
        subsystems=subs,
        fault_classes=fault_classes,
        subsystem=primary_sub,
        fault_class=primary_fc,
        fingerprint=fp.value,
        core=core,
        tokens=fp.tokens[:MAX_TOKENS],
        has_log=has_log,
        templates=templates,
    )


_SCHEMA = """
CREATE TABLE IF NOT EXISTS known_issues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source TEXT NOT NULL,
  source_id TEXT NOT NULL,
  series_key TEXT NOT NULL DEFAULT '',
  urls_json TEXT NOT NULL DEFAULT '[]',
  subsystem TEXT NOT NULL DEFAULT '',
  fault_class TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  core_json TEXT NOT NULL DEFAULT '{}',
  tokens_json TEXT NOT NULL DEFAULT '[]',
  templates_json TEXT NOT NULL DEFAULT '[]',
  title TEXT NOT NULL DEFAULT '',
  symptom TEXT NOT NULL DEFAULT '',
  root_cause TEXT NOT NULL DEFAULT '',
  fix_json TEXT NOT NULL DEFAULT '{}',
  log_snippets_json TEXT NOT NULL DEFAULT '[]',
  confidence REAL NOT NULL DEFAULT 0.0,
  extracted INTEGER NOT NULL DEFAULT 0,
  extracted_at TEXT NOT NULL DEFAULT '',
  extraction_model TEXT NOT NULL DEFAULT '',
  source_date TEXT NOT NULL DEFAULT '',
  version_tag TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unknown',
  ingested_at TEXT NOT NULL,
  match_count INTEGER NOT NULL DEFAULT 0,
  last_matched_at TEXT NOT NULL DEFAULT '',
  use_count INTEGER NOT NULL DEFAULT 0,
  last_used_at TEXT NOT NULL DEFAULT '',
  UNIQUE(source, source_id)
);
CREATE INDEX IF NOT EXISTS idx_ki_class ON known_issues(subsystem, fault_class);
CREATE INDEX IF NOT EXISTS idx_ki_fp ON known_issues(fingerprint);
CREATE INDEX IF NOT EXISTS idx_ki_series ON known_issues(series_key);
CREATE TABLE IF NOT EXISTS ingest_cursor (
  source TEXT PRIMARY KEY,
  watermark TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class KnownIssueStore:
    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path) if db_path else default_store_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._conn = sqlite3.connect(str(self.db_path), timeout=30)
        self._batch_depth = 0
        self._conn.row_factory = sqlite3.Row
        # dedicated scan connection: bytes text_factory lets the C gate read
        # gate columns zero-copy; row tuples only, never handed to callers
        self._scan_conn: sqlite3.Connection | None = None
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        cols = {row[1] for row in self._conn.execute(
            "PRAGMA table_info(known_issues)")}
        migrations = {
            "series_key": "TEXT NOT NULL DEFAULT ''",
            "symptom": "TEXT NOT NULL DEFAULT ''",
            "tokens_json": "TEXT NOT NULL DEFAULT '[]'",
            "templates_json": "TEXT NOT NULL DEFAULT '[]'",
            "extracted": "INTEGER NOT NULL DEFAULT 0",
            "extracted_at": "TEXT NOT NULL DEFAULT ''",
            "extraction_model": "TEXT NOT NULL DEFAULT ''",
            "source_date": "TEXT NOT NULL DEFAULT ''",
            "version_tag": "TEXT NOT NULL DEFAULT ''",
            # retention feedback (value signals for prune)
            "match_count": "INTEGER NOT NULL DEFAULT 0",
            "last_matched_at": "TEXT NOT NULL DEFAULT ''",
            "use_count": "INTEGER NOT NULL DEFAULT 0",
            "last_used_at": "TEXT NOT NULL DEFAULT ''",
        }
        for name, ddl in migrations.items():
            if name not in cols:  # migrate an earlier stage-1 DB
                self._conn.execute(f"ALTER TABLE known_issues ADD COLUMN {name} {ddl}")
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ki_series ON known_issues(series_key)")
        self._conn.commit()
        try:
            self.db_path.chmod(0o600)
        except OSError:
            pass

    def close(self) -> None:
        if self._scan_conn is not None:
            self._scan_conn.close()
            self._scan_conn = None
        self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _commit(self) -> None:
        """Commit now unless inside a batch() transaction."""
        if self._batch_depth == 0:
            self._conn.commit()

    @contextmanager
    def batch(self):
        """Group writes into one transaction (bulk ingest)."""
        self._batch_depth += 1
        ok = False
        try:
            yield
            ok = True
        finally:
            self._batch_depth -= 1
            if self._batch_depth == 0:
                if ok:
                    self._conn.commit()
                else:
                    self._conn.rollback()

    def exists(self, source: str, source_id: str) -> bool:
        """Cheap idempotency probe (indexed), so re-crawls skip classification."""
        return self._conn.execute(
            "SELECT 1 FROM known_issues WHERE source=? AND source_id=? LIMIT 1",
            (source, source_id)).fetchone() is not None

    # ---------------------------------------------------------------- ingest

    def upsert(self, *, source: str, source_id: str, url: str, title: str,
               classification: Classification, root_cause: str = "",
               fix: dict | None = None, confidence: float = 0.0,
               status: str = "unknown", series_key: str = "",
               source_date: str = "", version_tag: str = "",
               merge: bool = True) -> bool:
        """Insert or dedupe. Returns True when a NEW row was created.

        Dedup rules, in order: (source, source_id) idempotency; the same
        normalized patch-series title (v1/v2/v3 + Re:) merges; the same
        structural fingerprint (cross-source) merges. Merged rows collect URLs.

        Fingerprint merge is restricted to signatures with a concrete triage
        signal (kind=struct, non-empty sig): a words-only or device-only
        fingerprint would flatten unrelated issues into one row.
        """
        row = self._conn.execute(
            "SELECT id, urls_json FROM known_issues WHERE source=? AND source_id=?",
            (source, source_id)).fetchone()
        if row is not None:
            return False
        fix = _sanitize_fix(fix)
        title = _clean_text(title, TITLE_LEN)
        root_cause = _clean_text(root_cause, ROOT_CAUSE_LEN)
        dup = None
        # Versioned documentation entries are distinct issues even when they
        # share a structural signature (e.g. two NVMe known/fixed entries).
        # Only the (source, source_id) idempotency key de-duplicates them.
        if merge and not source.startswith("redhat-docs"):
            if series_key:
                dup = self._conn.execute(
                    "SELECT id, urls_json, source_date, status, fix_json "
                    "FROM known_issues WHERE series_key=? AND version_tag=? "
                    "LIMIT 1", (series_key, version_tag)).fetchone()
            core = classification.core or {}
            if (dup is None and core.get("kind") == "struct"
                    and core.get("sig")):
                dup = self._conn.execute(
                    "SELECT id, urls_json, source_date, status, fix_json "
                    "FROM known_issues WHERE fingerprint=? AND version_tag=? "
                    "LIMIT 1",
                    (classification.fingerprint, version_tag)).fetchone()
        if dup is not None:
            updates: dict = {}
            urls = json.loads(dup["urls_json"])
            if url and url not in urls:
                urls.append(url)
                updates["urls_json"] = json.dumps(urls, ensure_ascii=False)
            # Backfill metadata on an existing record (a crawl re-encounter
            # can enrich a row created before source_date/status existed).
            if source_date and not dup["source_date"]:
                updates["source_date"] = str(source_date)[:40]
            if status == "fixed" and dup["status"] != "fixed":
                updates["status"] = "fixed"
            existing_fix = json.loads(dup["fix_json"])
            changed_fix = False
            for key in ("bug", "url"):
                if fix.get(key) and not existing_fix.get(key):
                    existing_fix[key] = fix[key]
                    changed_fix = True
            if changed_fix:
                updates["fix_json"] = json.dumps(existing_fix, ensure_ascii=False)
            if updates:
                sets = ", ".join(f"{key}=?" for key in updates)
                self._conn.execute(
                    f"UPDATE known_issues SET {sets} WHERE id=?",
                    (*updates.values(), dup["id"]))
                self._commit()
            return False
        self._conn.execute(
            "INSERT INTO known_issues(source, source_id, series_key, urls_json, "
            "subsystem, fault_class, fingerprint, core_json, tokens_json, "
            "templates_json, title, "
            "root_cause, fix_json, confidence, source_date, version_tag, status, "
            "ingested_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (source, source_id, series_key,
             json.dumps([url] if url else [], ensure_ascii=False),
             classification.subsystem, classification.fault_class,
             classification.fingerprint,
             json.dumps(classification.core, ensure_ascii=False),
             json.dumps(classification.tokens, ensure_ascii=False),
             json.dumps(classification.templates, ensure_ascii=False),
             title, root_cause, json.dumps(fix, ensure_ascii=False),
             float(confidence), str(source_date or "")[:40],
             str(version_tag or "")[:40], status, _now()))
        self._commit()
        return True

    # ---------------------------------------------------------------- cursor

    def get_watermark(self, source: str) -> str:
        row = self._conn.execute(
            "SELECT watermark FROM ingest_cursor WHERE source=?", (source,)).fetchone()
        return row["watermark"] if row else ""

    def set_watermark(self, source: str, watermark: str) -> None:
        self._conn.execute(
            "INSERT INTO ingest_cursor(source, watermark, updated_at) VALUES(?,?,?) "
            "ON CONFLICT(source) DO UPDATE SET watermark=excluded.watermark, "
            "updated_at=excluded.updated_at",
            (source, str(watermark), _now()))
        self._commit()

    # ---------------------------------------------------------------- query

    def list(self, subsystem: str | None = None, fault_class: str | None = None,
             limit: int = 100) -> list[dict]:
        sql = ("SELECT id, source, source_id, urls_json, subsystem, fault_class, "
               "fingerprint, title, symptom, root_cause, fix_json, confidence, "
               "extracted, source_date, version_tag, status, ingested_at "
               "FROM known_issues")
        clauses, params = [], []
        if subsystem:
            clauses.append("subsystem=?")
            params.append(subsystem)
        if fault_class:
            clauses.append("fault_class=?")
            params.append(fault_class)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, limit))
        rows = self._conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["urls"] = json.loads(d.pop("urls_json"))
            d["fix"] = json.loads(d.pop("fix_json"))
            out.append(d)
        return out

    def get(self, issue_id: int) -> dict | None:
        row = self._conn.execute(
            "SELECT * FROM known_issues WHERE id=?", (issue_id,)).fetchone()
        return self._row_dict(row) if row else None

    def get_by_source_id(self, source: str, source_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT * FROM known_issues WHERE source=? AND source_id=?",
            (source, source_id)).fetchone()
        return self._row_dict(row) if row else None

    def get_by_series_key(self, key: str) -> dict | None:
        if not key:
            return None
        row = self._conn.execute(
            "SELECT * FROM known_issues WHERE series_key=? LIMIT 1", (key,)).fetchone()
        return self._row_dict(row) if row else None

    def search(self, *, fingerprint: str = "", fault_classes=None,
               subsystems=None, tokens=None, limit: int = 5,
               weights: dict | None = None, has_log: bool = False,
               has_dev: bool = False, has_codes: bool = False,
               version_filter: str | None = None,
               templates=None) -> list[dict]:
        """Recall known issues for one live problem (single-query wrapper)."""
        return self.search_multi(
            [("", dict(fingerprint=fingerprint, fault_classes=fault_classes,
                       subsystems=subsystems, tokens=tokens, has_log=has_log,
                       has_dev=has_dev, has_codes=has_codes,
                       templates=templates))],
            limit=limit, weights=weights, version_filter=version_filter)

    def search_multi(self, queries: list[tuple[str, dict]], *, limit: int = 5,
                     weights: dict | None = None,
                     version_filter: str | None = None) -> list[dict]:
        """Score several query blocks against the store in ONE table scan.

        `queries` is a list of (tag, params) — params carry fingerprint /
        fault_classes / subsystems / tokens / has_log / has_dev / has_codes.
        Each row is read and JSON-parsed once, then scored against every
        query; the best query wins (its tag lands in `block`). A diagnosis
        with N blocks therefore costs one scan, not N.
        """
        w = dict(DEFAULT_MATCH_WEIGHTS)
        if weights:
            for key, value in weights.items():
                if key in w:
                    try:
                        w[key] = float(value)
                    except (TypeError, ValueError):
                        pass
        # Generic triage buckets (warning/fault/driver/…) are not a real
        # similarity signal; matching on them would inject unrelated issues.
        parsed = []
        for tag, q in queries:
            parsed.append((
                tag,
                str(q.get("fingerprint") or ""),
                {str(x) for x in (q.get("fault_classes") or ())
                 if x and x not in _GENERIC_CLASSES},
                {str(x) for x in (q.get("subsystems") or ())
                 if x and x != "unclassified"},
                {str(t).lower() for t in (q.get("tokens") or ()) if t},
                [str(t) for t in (q.get("templates") or ()) if t],
                bool(q.get("has_log")),
                bool(q.get("has_dev")) or bool(q.get("has_codes")),
            ))
        now_year = datetime.now(timezone.utc).year
        # Two-phase scan: read ONLY the cheap gate columns for every row, let
        # the C gate decide which rows could possibly pass, then re-fetch the
        # full record (text fields + blobs) for those few candidates. The
        # Python pass below re-applies the full gate itself, so results are
        # identical with or without the extension (tests/test_fast.py parity).
        if self._scan_conn is None:
            scan = self._scan_conn = sqlite3.connect(str(self.db_path), timeout=30)
            scan.row_factory = None
            scan.text_factory = bytes  # C gate reads these zero-copy
        scan_rows = self._scan_conn.execute(
            "SELECT " + ", ".join(_SCAN_COLS) +
            " FROM known_issues ORDER BY id DESC").fetchall()
        if _gate_fast is not None and parsed:
            gate_queries = [
                (fp, tuple(cls), tuple(sub), tuple(toks), tuple(tpls))
                for _tag, fp, cls, sub, toks, tpls, _hl, _hd in parsed]
            try:
                cand_idx = _gate_fast(
                    scan_rows, gate_queries, version_filter,
                    _SCAN_COLS.index("subsystem"), _SCAN_COLS.index("fault_class"),
                    _SCAN_COLS.index("fingerprint"), _SCAN_COLS.index("tokens_json"),
                    _SCAN_COLS.index("templates_json"), _SCAN_COLS.index("version_tag"))
            except Exception:
                cand_idx = range(len(scan_rows))
        else:
            cand_idx = range(len(scan_rows))
        if not cand_idx:
            return []
        cand_ids = [scan_rows[i][0] for i in cand_idx]
        rows: list[tuple] = []
        for k in range(0, len(cand_ids), 900):  # stay under SQLITE_MAX_VARIABLES
            chunk = cand_ids[k:k + 900]
            rows.extend(self._conn.execute(
                "SELECT " + ", ".join(_FULL_COLS) + " FROM known_issues WHERE id IN ("
                + ",".join("?" * len(chunk)) + ")", chunk).fetchall())
        best: dict[int, dict] = {}
        for row in rows:
            (row_id, source, source_id, subsystem, fault_class, row_fp,
             tokens_json, templates_json, title, symptom, root_cause,
             fix_json, confidence, extracted, source_date, row_version,
             status, ingested_at, urls_json, snippets_json) = row
            # Versioned documentation (e.g. RHEL known/fixed issues) is only
            # eligible for an exact product-version match. Never mix 10.2 with
            # 10.3, and never inject versioned docs when the version is unknown.
            if row_version and row_version != version_filter:
                continue
            row_token_list = json.loads(tokens_json)
            row_tokens = set(row_token_list)
            row_templates = json.loads(templates_json or "[]")
            fix = None  # parsed on the first matching query only
            top = None  # (score, sim, why, tag)
            for tag, fingerprint, q_classes, q_subs, q_tokens, q_templates, \
                    has_log, has_dev_codes in parsed:
                inter = len(q_tokens & row_tokens)
                union = len(q_tokens) + len(row_tokens) - inter
                sim = inter / union if inter and union else 0.0
                exact = bool(fingerprint) and row_fp == fingerprint
                tsim, template_hit = template_similarity(q_templates, row_templates)
                same_class = fault_class in q_classes
                same_sub = subsystem in q_subs
                # Recall gate, calibrated by the live A/B (2026-12-18: KB on
                # regressed eval cases; the result dumps named the junk):
                #  * real token overlap (sim >= 0.20) admits on its own;
                #  * every structural signal — exact fingerprint, majority
                #    template overlap (tsim >= 0.5), subsystem, fault class —
                #    needs token corroboration (sim >= 0.15): fingerprints
                #    degrade to bare signatures without dev/codes (OOM/EDAC
                #    collisions), and template masking over-collapses
                #    "possible deadlock in <fn>" boilerplate (the <fn> is
                #    masked away, tsim 0.5 between unrelated deadlocks);
                #  * nothing admits on structure alone.
                # All signals still contribute to the score. (Keep in sync
                # with _fast.c kb_gate; parity tests enforce it.)
                if not (sim >= 0.20
                        or ((exact or (template_hit and tsim >= 0.5)
                             or same_class or same_sub) and sim >= 0.15)):
                    continue
                if fix is None:
                    fix = json.loads(fix_json)
                score = w["base"]
                why: list[str] = []
                if template_hit:
                    score += w["exact_template"]
                    why.append("exact message template" if tsim >= 0.999
                               else f"message template overlap {tsim:.2f}")
                if exact:
                    score += w["exact_fingerprint"]
                    why.append("exact fingerprint")
                if same_class:
                    score += w["same_fault_class"]
                    why.append(f"same fault class ({fault_class})")
                if same_sub:
                    score += w["same_subsystem"]
                    why.append("same subsystem")
                if sim > 0:
                    score += w["token_similarity"] * sim
                    why.append(f"token similarity {sim:.2f}")
                if has_log:
                    score += w["log_line"]
                    why.append("log evidence")
                if has_dev_codes:
                    score += w["device_or_codes"]
                    why.append("device/error-code evidence")
                if fix.get("commit"):
                    score += w["fix_pointer"]
                    why.append("known fix commit")
                if row_version:
                    why.append(f"version {row_version}")
                if status == "fixed":
                    score += w["fixed_bug"]
                    why.append("fixed issue")
                title_lower = str(title).lower().lstrip()
                if title_lower.startswith(("[patch", "re: [patch")):
                    score += w["patch"]
                    why.append("patch")
                if source.startswith(("bugzilla:", "gitlab:", "redhat-docs")) \
                        or source == "launchpad":
                    score += w["tracker_report"]
                    why.append("tracker/doc report")
                try:
                    age = max(0,
                              now_year
                              - datetime.fromisoformat(source_date).year)
                    freshness = max(0.0, 1.0 - age / 5.0)
                except (TypeError, ValueError):
                    freshness = 0.0
                if freshness > 0:
                    score += w["recency"] * freshness
                    why.append("recent")
                if top is None or score > top[0]:
                    top = (score, sim, why, tag)
            if top is None:
                continue
            score, sim, why, tag = top
            d = dict(zip(_FULL_COLS, row, strict=True))
            d.pop("tokens_json")
            d.pop("fix_json")
            d["urls"] = json.loads(urls_json)
            d["log_snippets"] = json.loads(snippets_json)
            d["tokens"] = row_token_list
            d["templates"] = row_templates
            d["fix"] = fix
            d["similarity"] = round(sim, 3)
            d["score"] = round(score, 3)
            d["match"] = ", ".join(why)
            if tag:
                d["block"] = tag
            best[row_id] = d
        out = sorted(best.values(), key=lambda d: (d["score"], d["id"]),
                     reverse=True)
        return out[:max(1, limit)]

    @staticmethod
    def _row_dict(row: sqlite3.Row) -> dict:
        d = dict(row)
        d["urls"] = json.loads(d.pop("urls_json"))
        d["core"] = json.loads(d.pop("core_json"))
        d["tokens"] = json.loads(d.pop("tokens_json"))
        d["fix"] = json.loads(d.pop("fix_json"))
        d["log_snippets"] = json.loads(d.pop("log_snippets_json"))
        return d

    def set_extraction(self, issue_id: int, *, symptom: str, root_cause: str,
                       fix: dict, log_snippets: list[str], confidence: float,
                       model: str = "") -> None:
        fix = _sanitize_fix(fix)
        self._conn.execute(
            "UPDATE known_issues SET symptom=?, root_cause=?, fix_json=?, "
            "log_snippets_json=?, confidence=?, extracted=1, extracted_at=?, "
            "extraction_model=? WHERE id=?",
            (_clean_text(symptom, ROOT_CAUSE_LEN),
             _clean_text(root_cause, ROOT_CAUSE_LEN),
             json.dumps(fix, ensure_ascii=False),
             json.dumps([str(s)[:200] for s in (log_snippets or [])[:4]],
                        ensure_ascii=False),
             max(0.0, min(1.0, float(confidence or 0.0))), _now(), model, issue_id))
        self._commit()

    # ---------------------------------------------------------- retention

    def mark_extraction_empty(self, issue_id: int, model: str = "") -> None:
        """Extraction was attempted and found nothing usable (e.g. a feature
        patch, not a bug report). extracted=2 keeps the row out of the
        resumable backfill queue without pretending it has a distilled cause.
        """
        self._conn.execute(
            "UPDATE known_issues SET extracted=2, extracted_at=?, "
            "extraction_model=? WHERE id=? AND extracted=0",
            (_now(), model, issue_id))
        self._commit()

    def record_matches(self, ids: list[int]) -> None:
        """Feedback: these records were injected as top matches of a diagnosis.

        Match history is a value signal for `prune`: a record the recall keeps
        surfacing for real problems has proven its index is useful, even if no
        model ever declared it applied.
        """
        clean = []
        for value in ids or []:
            try:
                clean.append(int(value))
            except (TypeError, ValueError):
                continue
        if not clean:
            return
        placeholders = ",".join("?" * len(clean))
        self._conn.execute(
            "UPDATE known_issues SET match_count = match_count + 1, "
            f"last_matched_at = ? WHERE id IN ({placeholders})",
            [_now(), *clean])
        self._commit()

    def record_usage(self, usage: list[dict]) -> int:
        """Feedback: the model declared how it used each injected record.

        Only `applied` counts as value — `considered`/`rejected` mean the
        record was seen but not needed, which is no reason to keep it longer.
        Unknown ids are ignored (they simply do not exist). Returns the number
        of records touched.
        """
        applied: list[int] = []
        for entry in usage or []:
            if not isinstance(entry, dict) or entry.get("used") != "applied":
                continue
            try:
                applied.append(int(entry.get("id")))
            except (TypeError, ValueError):
                continue
        touched = 0
        now = _now()
        for issue_id in dict.fromkeys(applied):  # dedupe, keep order
            cur = self._conn.execute(
                "UPDATE known_issues SET use_count = use_count + 1, "
                "last_used_at = ? WHERE id = ?", (now, issue_id))
            touched += cur.rowcount
        if touched:
            self._commit()
        return touched

    def prune(self, max_records: int, protect_days: int = 30,
              dry_run: bool = False) -> dict:
        """Bound the store: evict the least valuable records past the cap.

        The store only grows (upsert merges duplicates, never deletes), and
        every diagnosis scans it in full — retention is what keeps recall
        latency and disk bounded.

        Never evicted: version-tagged docs (curated, version-gated at recall),
        `status='fixed'`, records the model actually applied (`use_count>0`),
        and anything ingested within `protect_days` (a fresh record has not
        had time to prove value; without the grace window a capped store
        would evict the very batch that was just ingested). Among the rest,
        eviction runs least-valuable-first: unextracted and pointer-less
        records first, then by match history, oldest ingest first.

        `max_records <= 0` disables pruning. `dry_run` computes the report
        without touching the database.
        """
        total = self.count()
        report = {"total_before": total, "cap": int(max_records),
                  "evicted": 0, "dry_run": bool(dry_run),
                  "total_after": total}
        if max_records <= 0 or total <= max_records:
            return report
        cutoff = (datetime.now(timezone.utc)
                  - timedelta(days=max(0, int(protect_days)))
                  ).strftime("%Y-%m-%dT%H:%M:%SZ")
        evict_count = total - int(max_records)
        rows = self._conn.execute(
            "SELECT id FROM known_issues "
            "WHERE version_tag = '' AND status <> 'fixed' AND use_count = 0 "
            "AND ingested_at < ? "
            # least valuable first: 0/1 encodings sort unextracted,
            # pointer-less and unmatched records to the front; then oldest.
            "ORDER BY (extracted = 1) ASC, (fix_json <> '{}') ASC, "
            "match_count ASC, ingested_at ASC LIMIT ?",
            (cutoff, evict_count)).fetchall()
        ids = [row["id"] for row in rows]
        if not ids:
            report["note"] = ("every record is protected (versioned, fixed, "
                              "applied, or within the grace window)")
            return report
        if not dry_run:
            placeholders = ",".join("?" * len(ids))
            with self.batch():
                self._conn.execute(
                    f"DELETE FROM known_issues WHERE id IN ({placeholders})",
                    ids)
            # VACUUM reclaims the freed pages (it cannot run inside a
            # transaction; batch() has committed by now).
            self._conn.execute("VACUUM")
        report["evicted"] = len(ids)
        report["total_after"] = total - len(ids)
        return report

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM known_issues").fetchone()[0]

    def backfill_templates(self, limit: int = 0) -> dict:
        """Fill templates_json for rows ingested before the template key.

        The stored material is what the store deliberately kept: the verbatim
        log snippets of an extracted record, else the title (ingest titles for
        tracker reports are often the log line itself). Rows where neither
        yields a template (a plain patch subject) stay empty — the patch title
        is not a kernel message and must not masquerade as one.
        """
        sql = ("SELECT id, title, log_snippets_json FROM known_issues "
               "WHERE templates_json = '[]' ORDER BY id")
        if limit:
            sql += f" LIMIT {int(limit)}"
        rows = self._conn.execute(sql).fetchall()
        filled = 0
        with self.batch():
            for row in rows:
                snippets = json.loads(row["log_snippets_json"] or "[]")
                tpls = templates_from_lines(snippets, cap=8)
                if not tpls:
                    tpls = templates_from_lines([row["title"] or ""], cap=1)
                if not tpls:
                    continue
                self._conn.execute(
                    "UPDATE known_issues SET templates_json=? WHERE id=?",
                    (json.dumps(tpls, ensure_ascii=False), row["id"]))
                filled += 1
        return {"scanned": len(rows), "filled": filled,
                "empty": len(rows) - filled}

    def backfill_versions(self, tree: str | Path, limit: int = 0) -> dict:
        """Resolve fix commit hashes to the first release tag containing them.

        Deterministic (git describe --contains against a kernel source tree):
        sets fix.upgrade_to so recall can label a record ALREADY FIXED / NOT
        yet in the running kernel. Rows whose commit is not in the tree are
        left untouched; an existing upgrade_to is overwritten only when the
        tree resolves the commit authoritatively.
        """
        from .srcmap import first_release_tag  # local: keep module import light

        rows = self._conn.execute(
            "SELECT id, fix_json FROM known_issues ORDER BY id").fetchall()
        scanned = resolved = updated = 0
        cache: dict[str, str] = {}
        with self.batch():
            for row in rows:
                if limit and scanned >= limit:
                    break
                try:
                    fix = json.loads(row["fix_json"] or "{}")
                except (TypeError, ValueError):
                    continue
                commit = str(fix.get("commit") or "").strip()
                if not commit:
                    continue
                scanned += 1
                if commit not in cache:
                    cache[commit] = first_release_tag(tree, commit)
                tag = cache[commit]
                if not tag:
                    continue
                resolved += 1
                if fix.get("upgrade_to") != tag:
                    fix["upgrade_to"] = tag
                    self._conn.execute(
                        "UPDATE known_issues SET fix_json=? WHERE id=?",
                        (json.dumps(fix, ensure_ascii=False), row["id"]))
                    updated += 1
        return {"scanned": scanned, "resolved": resolved, "updated": updated,
                "unresolved": scanned - resolved}

    def stats(self) -> dict:
        """Per-level bucket counts: the taxonomy tree."""
        l1 = [dict(r) for r in self._conn.execute(
            "SELECT subsystem, COUNT(*) n FROM known_issues GROUP BY subsystem "
            "ORDER BY n DESC").fetchall()]
        l2 = [dict(r) for r in self._conn.execute(
            "SELECT subsystem, fault_class, COUNT(*) n FROM known_issues "
            "GROUP BY subsystem, fault_class ORDER BY n DESC LIMIT 50").fetchall()]
        return {"total": self.count(), "subsystems": l1, "classes": l2}


def default_store_path() -> Path:
    env = os.environ.get("DMESG_AGENT_KNOWN_ISSUES_DB", "").strip()
    return Path(env).expanduser() if env else data_dir() / "known-issues.db"
