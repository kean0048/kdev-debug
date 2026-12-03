"""Cross-run case library (sashiko bug-store ideas), shadow mode by default.

Every confirmed finding is reduced to a *structural fingerprint* built from its
verbatim evidence quotes: matched log-signature classes + device tokens + error
codes + subsystem routing. Volatile values (timestamps, PIDs, sectors, hex
addresses) are normalized away, so the same fault on the same host maps to the
same fingerprint across boots while different fault classes stay apart.

Findings without usable evidence fall back to the original content-word
fingerprint (subsystem + title + root cause), preserving the zero-token
recurrence behaviour of the previous tracker.

Shadow mode: matches are recorded and annotated, but never change the
analysis. A later release turns exact matches against ``confirmed`` cases into
a fast path (LLM judges only the delta versus the stored case).

Storage: SQLite at ``$XDG_DATA_HOME/dmesg-agent/knowledge.db`` (0600).
Override with ``--knowledge-db`` or ``DMESG_AGENT_KNOWLEDGE_DB``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .paths import data_dir
from .playbooks import subsystems_from_signatures
from .triage import SIGNATURES

DEFAULT_FUZZY = 0.65   # similar-case recall threshold (evidence fingerprints)
TEXT_MERGE = 0.5       # near-duplicate merge threshold (text fallback, legacy)
MAX_CASES_PER_HOST = 2000

STATUSES = ("candidate", "confirmed", "dismissed", "fixed")

# ---------------------------------------------------------------- regexes

_TS_RE = re.compile(r"^\s*\[[^\]]*\]\s*")
_JOURNAL_TS_RE = re.compile(
    r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+:\s*")
_HEX_RE = re.compile(r"0x[0-9a-fA-F]+")
_NUM_RE = re.compile(r"\b\d+\b")
_FLOAT_RE = re.compile(r"\b\d+\.\d+\b")
_LOOSE_NUM_RE = re.compile(r"\d+")  # also inside units: 10kB / 0.5%
_CODE_RE = re.compile(r"\b(serr|emask|errno)\s*[:=]?\s*(0x[0-9a-fA-F]+|-?\d+)", re.IGNORECASE)
_NV_ERR_RE = re.compile(r"\b(NV_ERR_[A-Z0-9_]+)\b")
_DEV_RE = re.compile(
    r"\b(ata\d+(?:\.\d+)?|nvme\d+(?:n\d+)?(?:p\d+)?|sd[a-z]+\d*|dm-\d+|md\d+|loop\d+"
    r"|wl[a-z0-9]+|enp\d+s\d+|eth\d+)\b", re.IGNORECASE)
_SYM_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\+0x")
_MOD_RE = re.compile(r"\[([a-z0-9_\-]+)\]")
_WORD_RE = re.compile(r"[a-z][a-z0-9_.+-]{2,}")

# legacy text-fingerprint semantics (kept identical to the old tracker)
_STOPWORDS = {
    "the", "a", "an", "is", "are", "was", "were", "be", "being", "been",
    "of", "in", "on", "at", "to", "for", "with", "and", "or", "but", "not",
    "this", "that", "these", "those", "it", "its", "may", "might", "can",
    "could", "would", "should", "has", "have", "had", "from", "by", "as",
    "due", "likely", "possible", "probably", "seen", "issue", "problem",
    "error", "errors", "failure", "failures", "failed", "suspected",
}
_TEXT_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_.+-]*")


class KnowledgeError(Exception):
    pass


# ------------------------------------------------------------ fingerprints

@dataclass
class Fingerprint:
    kind: str                 # "evidence" | "text"
    value: str                # sha256 hex, first 16 chars (exact-match key)
    core: dict = field(default_factory=dict)
    tokens: list[str] = field(default_factory=list)


def _jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def text_words(*texts: str) -> frozenset[str]:
    blob = " ".join(t.lower() for t in texts if t)
    return frozenset(w for w in _TEXT_WORD_RE.findall(blob)
                     if len(w) > 1 and w not in _STOPWORDS)


def _normalize(text: str) -> str:
    text = _TS_RE.sub("", text.strip()).lower()
    text = _HEX_RE.sub(" <hex> ", text)
    text = _NUM_RE.sub(" <n> ", text)
    return text


def signature_hits(text: str) -> list[tuple[int, str]]:
    """First-hit (position, name) of every triage signature, in text order.

    The one pass that both `evidence_fingerprint` and the caller's L2
    ordering share: running every SIGNATURES pattern twice over the same
    text was most of `classify_text`'s cost.
    """
    hits: list[tuple[int, str]] = []
    for name, pat in SIGNATURES:
        m = pat.search(text or "")
        if m:
            hits.append((m.start(), name))
    hits.sort()
    return hits


def evidence_fingerprint(quotes: list[str],
                         hits: list[tuple[int, str]] | None = None) -> Fingerprint:
    """Structural fingerprint from verbatim log lines (deterministic).

    `hits` is an optional precomputed `signature_hits(text)` for `quotes`
    (joined by newlines) so a caller that also needs the ordering does not
    pay for the pattern scan twice.
    """
    text = "\n".join(quotes)
    if hits is None:
        hits = signature_hits(text)
    sig = sorted({name for _pos, name in hits})
    devices = sorted({m.group(1).lower() for m in _DEV_RE.finditer(text)})
    codes: set[str] = set()
    for m in _CODE_RE.finditer(text):
        word, val = m.group(1).lower(), m.group(2)
        if val.lower().startswith("0x"):
            codes.add(f"{word}={int(val, 16)}")
        elif word == "errno":
            codes.add(f"errno={int(val)}")
    for m in _NV_ERR_RE.finditer(text):
        codes.add("nv_err=" + m.group(1).lower().removeprefix("nv_err_"))
    subsystems = set(subsystems_from_signatures(set(sig)))
    for d in devices:
        if d.startswith(("ata", "sd", "nvme", "dm-", "md", "loop")):
            subsystems.add("storage")
        elif d.startswith(("eth", "enp", "wl")):
            subsystems.add("network")

    # collapse partition/device suffixes for fuzzy recall (ata6.00 → ata6,
    # nvme0n1p1 → nvme0n1) so device-number drift does not dilute similarity
    tokens: set[str] = set(sig) | set(codes)
    for d in devices:
        tokens.add(re.sub(r"p\d+$", "", re.sub(r"\.\d+$", "", d)))
    tokens |= {s.lower() for s in _SYM_RE.findall(text)}
    tokens |= {m.lower() for m in _MOD_RE.findall(text)}
    for word in _WORD_RE.findall(_normalize(text)):
        word = word.rstrip(".+-_")
        if len(word) >= 3 and word not in _STOPWORDS:
            tokens.add(word)

    if sig or devices or codes:
        core = {"kind": "struct", "subsystem": sorted(subsystems) or ["misc"],
                "sig": sig, "dev": devices, "codes": sorted(codes)}
    else:
        words = sorted({w for w in _WORD_RE.findall(_normalize(text))
                        if w not in _STOPWORDS and not w.isdigit()})[:12]
        core = {"kind": "words", "subsystem": sorted(subsystems) or ["misc"], "words": words}
    value = hashlib.sha256(
        json.dumps(core, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
    return Fingerprint(kind="evidence", value=value, core=core,
                       tokens=sorted(tokens)[:80])


def text_fingerprint(subsystem: str, title: str, root_cause: str) -> Fingerprint:
    """Legacy content-word fingerprint for findings without log evidence."""
    words = text_words(subsystem, title) or text_words(root_cause)
    core = {"kind": "text", "subsystem": subsystem, "words": sorted(words)}
    value = hashlib.sha256(" ".join(sorted(core["words"])).encode()).hexdigest()[:16]
    return Fingerprint(kind="text", value=value, core=core,
                       tokens=sorted(words)[:80])


def fingerprint_for_finding(finding: dict) -> Fingerprint | None:
    quotes = [str(ev.get("quote", "")) for ev in (finding.get("evidence") or [])
              if isinstance(ev, dict) and str(ev.get("quote", "")).strip()]
    if quotes:
        return evidence_fingerprint(quotes)
    fp = text_fingerprint(str(finding.get("subsystem", "")),
                          str(finding.get("title", "")),
                          str(finding.get("root_cause_hypothesis", "")))
    return fp if fp.tokens else None


# ------------------------------------------------------------------- store

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope_host TEXT NOT NULL,
  fp_kind TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  core_json TEXT NOT NULL,
  tokens_json TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  subsystem TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'candidate',
  root_cause TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  kernel TEXT NOT NULL DEFAULT '',
  occurrences INTEGER NOT NULL DEFAULT 0,
  promoted_via TEXT NOT NULL DEFAULT '',
  status_changed_at TEXT NOT NULL DEFAULT '',
  UNIQUE(scope_host, fp_kind, fingerprint)
);
CREATE TABLE IF NOT EXISTS occurrences (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  run_uuid TEXT NOT NULL,
  ts TEXT NOT NULL,
  kernel TEXT NOT NULL DEFAULT '',
  tier TEXT NOT NULL,
  score REAL NOT NULL DEFAULT 1.0,
  evidence_json TEXT NOT NULL DEFAULT '[]',
  evidence_pass INTEGER,
  UNIQUE(case_id, run_uuid)
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_uuid TEXT NOT NULL UNIQUE,
  ts TEXT NOT NULL,
  host TEXT NOT NULL,
  kernel TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  findings INTEGER NOT NULL DEFAULT 0,
  verified_pass INTEGER NOT NULL DEFAULT 0,
  verified_total INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cases_host ON cases(scope_host, last_seen);
"""


def default_db_path() -> Path:
    return data_dir() / "knowledge.db"


def resolve_db_path(cli_path: str | None = None) -> Path:
    if cli_path:
        return Path(cli_path)
    env = os.environ.get("DMESG_AGENT_KNOWLEDGE_DB")
    return Path(env) if env else default_db_path()


def _connect(path: Path) -> sqlite3.Connection:
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        conn = sqlite3.connect(str(path), timeout=10)
    except OSError as e:
        raise KnowledgeError(f"cannot open knowledge base {path}: {e}") from e
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(_SCHEMA)
    _migrate(conn)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns introduced after the first release of the case library."""
    case_cols = {r[1] for r in conn.execute("PRAGMA table_info(cases)")}
    for name, ddl in (("promoted_via", "TEXT NOT NULL DEFAULT ''"),
                      ("status_changed_at", "TEXT NOT NULL DEFAULT ''")):
        if name not in case_cols:
            conn.execute(f"ALTER TABLE cases ADD COLUMN {name} {ddl}")
    occ_cols = {r[1] for r in conn.execute("PRAGMA table_info(occurrences)")}
    if "evidence_pass" not in occ_cols:
        conn.execute("ALTER TABLE occurrences ADD COLUMN evidence_pass INTEGER")
    conn.commit()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _evidence_pass(finding: dict) -> int | None:
    """Did EVERY evidence quote of this finding verify verbatim?

    Returns None when the finding carries no evidence entries (nothing was
    verifiable) — such findings can never be auto-confirmed.
    """
    evs = [e for e in (finding.get("evidence") or []) if isinstance(e, dict)]
    if not evs:
        return None
    return 1 if all(e.get("verified") for e in evs) else 0


def record_run(db_path, host: str, result: dict, *, kernel: str = "", source: str = "",
               now: str | None = None, fuzzy_threshold: float = DEFAULT_FUZZY,
               verified: tuple[int, int] = (0, 0), run_uuid: str | None = None,
               auto_confirm: bool = True, min_runs: int = 2) -> dict:
    """Upsert every finding into the case library (shadow mode).

    Mutates each finding with ``f["recurrence"]`` (kept compatible with the
    previous tracker) and ``f["case"]``. Returns a summary dict meant for
    ``result["knowledge"]`` and the Markdown report.

    Recording never changes *this* run's conclusions. It does feed the
    promotion pipeline: a candidate that recurs in ``min_runs`` independent
    runs with every evidence quote verified verbatim in each becomes
    ``confirmed`` automatically (unless ``auto_confirm=False``), which arms
    the fast path and the declarative memory for the NEXT run.
    """
    ts = now or _now()
    run_uuid = run_uuid or uuid.uuid4().hex
    findings = [f for f in (result.get("findings") or []) if isinstance(f, dict)]
    matches: list[dict] = []
    seen: dict[tuple[str, str], dict] = {}
    new_cases = 0
    conn = _connect(Path(db_path))
    try:
        prev_run = conn.execute(
            "SELECT run_uuid FROM runs WHERE host=? ORDER BY id DESC LIMIT 1",
            (host,)).fetchone()
        for idx, f in enumerate(findings):
            fp = fingerprint_for_finding(f)
            if fp is None:
                continue
            key = (fp.kind, fp.value)
            if key in seen:
                info = dict(seen[key], finding_index=idx, title=str(f.get("title", "")))
                matches.append(info)
                _annotate(f, info)
                continue
            info, created = _match_or_create(
                conn, host, fp, f, ts, kernel, run_uuid, fuzzy_threshold,
                evidence_pass=_evidence_pass(f))
            if created:
                new_cases += 1
            info.update(finding_index=idx, title=str(f.get("title", "")))
            seen[key] = info
            matches.append(info)
            _annotate(f, info)

        diff = _run_diff(conn, prev_run["run_uuid"] if prev_run else None, run_uuid)
        conn.execute(
            "INSERT OR IGNORE INTO runs(run_uuid, ts, host, kernel, source, summary, "
            "findings, verified_pass, verified_total) VALUES(?,?,?,?,?,?,?,?,?)",
            (run_uuid, ts, host, kernel, source, str(result.get("summary", ""))[:4000],
             len(findings), int(verified[0]), int(verified[1])))
        _prune(conn, host)
        auto_promoted = (_auto_promote(conn, ts, max(1, min_runs))
                         if auto_confirm else [])
        conn.commit()
    except sqlite3.Error as e:
        raise KnowledgeError(f"knowledge base update failed: {e}") from e
    finally:
        conn.close()

    return {
        "mode": "shadow",
        "db": str(db_path),
        "host": host,
        "run_uuid": run_uuid,
        "matches": matches,
        "new_cases": new_cases,
        "recurrences": sum(1 for m in matches
                           if m["tier"] in ("exact", "merged") and m["occurrences"] >= 2),
        "auto_promoted": auto_promoted,
        "diff": diff,
    }


def host_history(db_path, host: str, limit: int = 8) -> dict | None:
    """Read prior context for this host (read-only; never creates the DB).

    Returns ``{"host", "cases", "last_run"}`` or None when there is nothing to
    show. The analysis prompt renders this before the first LLM pass so a
    repeatedly-failing machine is judged with its own history in view.
    """
    path = Path(db_path)
    if not path.exists():
        return None
    conn = _connect(path)
    try:
        cases = [dict(r) for r in conn.execute(
            "SELECT id, title, subsystem, severity, status, occurrences, last_seen, "
            "root_cause FROM cases WHERE scope_host=? ORDER BY last_seen DESC LIMIT ?",
            (host, max(1, limit))).fetchall()]
        last = conn.execute(
            "SELECT ts, summary, findings, verified_pass, verified_total FROM runs "
            "WHERE host=? ORDER BY id DESC LIMIT 1", (host,)).fetchone()
    except sqlite3.Error as e:
        raise KnowledgeError(f"knowledge base read failed: {e}") from e
    finally:
        conn.close()
    if not cases and last is None:
        return None
    return {"host": host, "cases": cases, "last_run": dict(last) if last else None}


def log_fingerprint(lines: list[str]) -> Fingerprint:
    """Structural fingerprint of the suspicious log content itself.

    Unlike ``fingerprint_for_finding`` this runs before the LLM, so the fast
    path can recognize a known fault from the raw log alone.
    """
    return evidence_fingerprint(["\n".join(lines)])


def _containment(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / min(len(a), len(b))


def loose_normalize(line: str) -> str:
    """Normalize a log line/quote for cross-run recurrence matching.

    Strips both `[monotonic]` and journalctl `Mon DD HH:MM:SS host unit:`
    prefixes and wildcards volatile numbers/hex, so the same fault line on the
    same boot or a later boot maps to the same text.
    """
    s = str(line or "").strip()
    s = _JOURNAL_TS_RE.sub("", s)
    s = _TS_RE.sub("", s)
    s = _FLOAT_RE.sub("<n>", s)
    s = _HEX_RE.sub("<hex>", s)
    s = _LOOSE_NUM_RE.sub("<n>", s)
    return " ".join(s.split()).casefold()


def find_confirmed_cases(db_path, host: str, tokens: list[str],
                         log_lines: list[str] | None = None,
                         threshold: float = 0.7, limit: int = 5) -> list[dict]:
    """All confirmed cases on this host that match the current log.

    Primary signal: one of the case's stored verbatim evidence quotes recurs in
    the current log after loose normalization (timestamps/numbers wildcarded) —
    precise and directly tied to the actual fault line. Fallback: token-set
    containment (superset-safe) with at least 5 shared tokens. Matching every
    case matters on machines with several known faults (e.g. two SATA links).
    """
    path = Path(db_path)
    if not path.exists():
        return []
    want = set(tokens)
    log_norm = [loose_normalize(line) for line in (log_lines or [])]
    exact: list[dict] = []
    fallback: list[tuple[dict, float]] = []
    seen: set[int] = set()
    conn = _connect(path)
    try:
        rows = conn.execute(
            "SELECT id, title, subsystem, severity, root_cause, occurrences, "
            "last_seen, tokens_json FROM cases "
            "WHERE scope_host=? AND status='confirmed' AND fp_kind='evidence' "
            "ORDER BY last_seen DESC LIMIT 20", (host,)).fetchall()
        for row in rows:
            hit = False
            for occ in conn.execute(
                    "SELECT evidence_json FROM occurrences WHERE case_id=? "
                    "ORDER BY id DESC LIMIT 2", (row["id"],)):
                for quote in (json.loads(occ["evidence_json"]) or [])[:2]:
                    q = loose_normalize(quote)
                    if len(q) >= 12 and any(q in ln or ln in q for ln in log_norm):
                        info = _case_info(row)
                        info.update(tier="evidence", score=1.0)
                        exact.append(info)
                        seen.add(row["id"])
                        hit = True
                        break
                if hit:
                    break
            if hit:
                continue
            if want:
                cand = set(json.loads(row["tokens_json"]))
                shared = len(want & cand)
                score = _containment(want, cand)
                if shared >= 5 and score >= threshold:
                    fallback.append((dict(row), score))
    except sqlite3.Error as e:
        raise KnowledgeError(f"knowledge base read failed: {e}") from e
    finally:
        conn.close()
    out = exact[:limit]
    for row, score in sorted(fallback, key=lambda x: -x[1]):
        if len(out) >= limit:
            break
        if row["id"] in seen:
            continue
        info = _case_info(row)
        info.update(tier="tokens", score=round(score, 3))
        out.append(info)
    return out


def find_confirmed_case(db_path, host: str, tokens: list[str],
                        log_lines: list[str] | None = None,
                        threshold: float = 0.7) -> dict | None:
    matches = find_confirmed_cases(db_path, host, tokens, log_lines=log_lines,
                                   threshold=threshold, limit=1)
    return matches[0] if matches else None


def _case_info(row: sqlite3.Row) -> dict:
    return {"case_id": row["id"], "title": row["title"],
            "subsystem": row["subsystem"], "severity": row["severity"],
            "root_cause": row["root_cause"], "occurrences": row["occurrences"],
            "last_seen": row["last_seen"]}


def _run_diff(conn: sqlite3.Connection, prev_uuid: str | None,
              current_uuid: str) -> dict | None:
    """Compare the case sets of this run and the previous run on the same host."""
    if not prev_uuid:
        return None

    def case_ids(run_uuid: str) -> set[int]:
        return {row["case_id"] for row in conn.execute(
            "SELECT DISTINCT case_id FROM occurrences WHERE run_uuid=?", (run_uuid,))}

    current, previous = case_ids(current_uuid), case_ids(prev_uuid)

    def rows(ids: set[int]) -> list[dict]:
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        return [{"case_id": r["id"], "title": r["title"], "severity": r["severity"],
                 "status": r["status"]}
                for r in conn.execute(
                    f"SELECT id, title, severity, status FROM cases WHERE id IN ({placeholders}) "
                    "LIMIT 10", tuple(ids))]

    return {"previous_run": prev_uuid,
            "new": rows(current - previous),
            "resolved": rows(previous - current),
            "ongoing": rows(current & previous)}


def _auto_promote(conn: sqlite3.Connection, ts: str, min_runs: int) -> list[int]:
    """Promote candidates earned by repetition with flawless verification.

    A candidate becomes confirmed when it appeared in at least ``min_runs``
    independent runs since its last status change and EVERY occurrence in that
    window had all its evidence quotes verified verbatim. This is the only
    automatic status transition in the library; it never touches the current
    run's conclusions, it arms the fast path / memory for the next run.
    """
    promoted: list[int] = []
    rows = conn.execute(
        "SELECT id, first_seen, status_changed_at FROM cases "
        "WHERE status='candidate'").fetchall()
    for r in rows:
        since = r["status_changed_at"] or r["first_seen"] or ""
        occ = conn.execute(
            "SELECT run_uuid, evidence_pass FROM occurrences WHERE case_id=? AND ts>=?",
            (r["id"], since)).fetchall()
        runs = {o["run_uuid"] for o in occ}
        if len(runs) < min_runs:
            continue
        if not occ or not all(o["evidence_pass"] == 1 for o in occ):
            continue
        conn.execute(
            "UPDATE cases SET status='confirmed', promoted_via=?, status_changed_at=? "
            "WHERE id=?",
            (f"auto:{len(runs)} runs, evidence 100%", ts, r["id"]))
        promoted.append(r["id"])
    return promoted


def _match_or_create(conn: sqlite3.Connection, host: str, fp: Fingerprint, finding: dict,
                     ts: str, kernel: str, run_uuid: str, fuzzy_threshold: float,
                     evidence_pass: int | None = None) -> tuple[dict, bool]:
    row = conn.execute(
        "SELECT * FROM cases WHERE scope_host=? AND fp_kind=? AND fingerprint=?",
        (host, fp.kind, fp.value)).fetchone()
    tier, score, similar_id, created, regression = "exact", 1.0, None, False, False

    if row is None:
        best: tuple[int, float] | None = None
        for cand in conn.execute(
                "SELECT id, tokens_json FROM cases WHERE scope_host=? AND fp_kind=?",
                (host, fp.kind)):
            cand_score = _jaccard(set(fp.tokens), set(json.loads(cand["tokens_json"])))
            if cand_score >= fuzzy_threshold and (best is None or cand_score > best[1]):
                best = (cand["id"], cand_score)
        if fp.kind == "text" and best and best[1] >= TEXT_MERGE:
            # legacy behaviour: reworded finding = same bug
            row = conn.execute("SELECT * FROM cases WHERE id=?", (best[0],)).fetchone()
            tier, score = "merged", best[1]
        else:
            cur = conn.execute(
                "INSERT INTO cases(scope_host, fp_kind, fingerprint, core_json, tokens_json, "
                "title, subsystem, severity, status, root_cause, first_seen, last_seen, "
                "kernel, occurrences, status_changed_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0,?)",
                (host, fp.kind, fp.value, json.dumps(fp.core, ensure_ascii=False),
                 json.dumps(fp.tokens), str(finding.get("title", ""))[:300],
                 str(finding.get("subsystem", ""))[:120],
                 str(finding.get("severity", ""))[:20], "candidate",
                 str(finding.get("root_cause_hypothesis", ""))[:2000], ts, ts, kernel, ts))
            row = conn.execute("SELECT * FROM cases WHERE id=?",
                               (cur.lastrowid,)).fetchone()
            created = True
            tier = "fuzzy" if best else "new"
            score = best[1] if best else 0.0
            similar_id = best[0] if best else None
    elif row["status"] == "fixed":
        # regression: reopen as a fresh candidate — the promotion window
        # restarts, so one flaky reappearance cannot re-arm the fast path
        conn.execute(
            "UPDATE cases SET status='candidate', promoted_via='', "
            "status_changed_at=? WHERE id=?", (ts, row["id"]))
        regression = True

    quotes = [str(ev.get("quote", "")) for ev in (finding.get("evidence") or [])
              if isinstance(ev, dict) and str(ev.get("quote", "")).strip()]
    cur = conn.execute(
        "INSERT OR IGNORE INTO occurrences(case_id, run_uuid, ts, kernel, tier, score, "
        "evidence_json, evidence_pass) VALUES(?,?,?,?,?,?,?,?)",
        (row["id"], run_uuid, ts, kernel, tier, float(score),
         json.dumps(quotes, ensure_ascii=False), evidence_pass))
    if cur.rowcount:
        conn.execute(
            "UPDATE cases SET occurrences=occurrences+1, last_seen=?, kernel=?, "
            "title=CASE WHEN title='' THEN ? ELSE title END, "
            "subsystem=CASE WHEN subsystem='' THEN ? ELSE subsystem END, "
            "severity=CASE WHEN severity='' THEN ? ELSE severity END, "
            "root_cause=CASE WHEN root_cause='' THEN ? ELSE root_cause END WHERE id=?",
            (ts, kernel, str(finding.get("title", ""))[:300],
             str(finding.get("subsystem", ""))[:120],
             str(finding.get("severity", ""))[:20],
             str(finding.get("root_cause_hypothesis", ""))[:2000], row["id"]))

    row = conn.execute("SELECT * FROM cases WHERE id=?", (row["id"],)).fetchone()
    info = {
        "case_id": row["id"],
        "tier": tier,
        "score": round(float(score), 3),
        "status": row["status"],
        "occurrences": row["occurrences"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "regression": regression,
        "similar_case_id": similar_id,
    }
    return info, created


def _annotate(finding: dict, info: dict) -> None:
    if info["occurrences"] >= 2:
        finding["recurrence"] = {"count": info["occurrences"],
                                 "first_seen": info["first_seen"]}
    finding["case"] = {
        "id": info["case_id"],
        "status": info["status"],
        "tier": info["tier"],
        "occurrences": info["occurrences"],
        "regression": info["regression"],
        "similar_case_id": info["similar_case_id"],
    }


def _prune(conn: sqlite3.Connection, host: str) -> None:
    count = conn.execute("SELECT COUNT(*) FROM cases WHERE scope_host=?",
                         (host,)).fetchone()[0]
    if count > MAX_CASES_PER_HOST:
        conn.execute(
            "DELETE FROM cases WHERE id IN (SELECT id FROM cases WHERE scope_host=? "
            "ORDER BY last_seen ASC LIMIT ?)", (host, count - MAX_CASES_PER_HOST))


# -------------------------------------------------------------- cases CLI

def _status_update(db_path: Path, case_id: int, status: str) -> int:
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            "UPDATE cases SET status=?, promoted_via=?, status_changed_at=? WHERE id=?",
            (status, "manual" if status == "confirmed" else "", _now(), case_id))
        conn.commit()
        if cur.rowcount == 0:
            print(f"error: case #{case_id} not found", file=sys.stderr)
            return 1
    finally:
        conn.close()
    print(f"case #{case_id} → {status}")
    return 0


def cases_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="dmesg-agent cases",
        description="inspect and manage the per-host case library (shadow mode)")
    parser.add_argument("--db", help="knowledge base path "
                                     "(default: $XDG_DATA_HOME/dmesg-agent/knowledge.db)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    subparsers = []
    lst = sub.add_parser("list", help="list cases")
    lst.add_argument("--host", help="only this host")
    lst.add_argument("--status", choices=STATUSES)
    lst.add_argument("--limit", type=int, default=30)
    subparsers.append(lst)
    show = sub.add_parser("show", help="show one case with its recent occurrences")
    show.add_argument("id", type=int)
    subparsers.append(show)
    for name, help_text in (("confirm", "mark a case confirmed (eligible for the future fast path)"),
                            ("dismiss", "mark a case dismissed (known noise)"),
                            ("fixed", "mark a case fixed (a recurrence will reopen it)")):
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("id", type=int)
        subparsers.append(sp)
    for sp in subparsers:
        # accept --db after the subcommand too (SUPPRESS: never override the
        # top-level value when the flag is absent)
        sp.add_argument("--db", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    db_path = resolve_db_path(args.db)
    if not db_path.exists() and args.cmd != "list":
        print(f"no knowledge base at {db_path} yet — run an analysis first")
        return 1

    if args.cmd in ("confirm", "dismiss", "fixed"):
        status = {"confirm": "confirmed", "dismiss": "dismissed", "fixed": "fixed"}[args.cmd]
        return _status_update(db_path, args.id, status)

    conn = _connect(db_path)
    try:
        if args.cmd == "list":
            sql = ("SELECT id, scope_host, status, occurrences, last_seen, subsystem, title "
                   "FROM cases")
            clauses, params = [], []
            if args.host:
                clauses.append("scope_host=?")
                params.append(args.host)
            if args.status:
                clauses.append("status=?")
                params.append(args.status)
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            sql += " ORDER BY last_seen DESC LIMIT ?"
            params.append(max(1, args.limit))
            rows = conn.execute(sql, params).fetchall()
            if not rows:
                print("(no cases)")
                return 0
            print(f"{'ID':>5}  {'STATUS':<10} {'OCC':>3}  {'LAST SEEN':<20} HOST")
            print(f"{'':>5}  {'':<10} {'':>3}  {'':<20} SUBSYSTEM / TITLE")
            for r in rows:
                print(f"{r['id']:>5}  {r['status']:<10} {r['occurrences']:>3}  "
                      f"{r['last_seen']:<20} {r['scope_host']}")
                print(f"{'':>5}  {r['subsystem'] or '?'} / {r['title'][:100]}")
            return 0

        row = conn.execute("SELECT * FROM cases WHERE id=?", (args.id,)).fetchone()
        if row is None:
            print(f"error: case #{args.id} not found", file=sys.stderr)
            return 1
        print(f"case #{row['id']}  [{row['status']}]  host={row['scope_host']}")
        print(f"  title:      {row['title']}")
        print(f"  subsystem:  {row['subsystem'] or '?'}   severity: {row['severity'] or '?'}")
        print(f"  occurrences:{row['occurrences']}  first: {row['first_seen']}  "
              f"last: {row['last_seen']}  kernel: {row['kernel'] or '?'}")
        if row["promoted_via"]:
            print(f"  promoted via: {row['promoted_via']}")
        print(f"  root cause: {row['root_cause'] or '(none)'}")
        print(f"  fingerprint({row['fp_kind']}): {row['fingerprint']}")
        print(f"  core: {json.dumps(json.loads(row['core_json']), ensure_ascii=False)}")
        print("  recent occurrences:")
        for occ in conn.execute(
                "SELECT ts, tier, score, evidence_json FROM occurrences "
                "WHERE case_id=? ORDER BY id DESC LIMIT 5", (args.id,)):
            print(f"  - {occ['ts']} via {occ['tier']} (score {occ['score']})")
            for quote in json.loads(occ["evidence_json"])[:2]:
                print(f"      | {str(quote)[:140]}")
        return 0
    finally:
        conn.close()
