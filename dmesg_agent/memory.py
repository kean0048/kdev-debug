"""Declarative long-term memory built from outcomes, not model-written code.

The GenericAgent lesson is the loop — experience -> distill -> recall -> measure —
not its implementation. Here every entry is data: a structural fingerprint, a
subsystem/fault-class prior, a compact root cause, provenance and a confidence.
No entry can execute anything; execution stays in `playbooks.py`.

Sources:
  * confirmed/fixed cases from the per-host case library (outcome memory);
  * extracted known-issue records from the community store (global memory).

Lifecycle: ``candidate`` -> ``promoted`` (used during diagnosis) -> ``demoted``.
Promotion is gated on an A/B comparison of two `run_eval --result-out` files;
repeated runs are scored conservatively (all-run detection, worst-run evidence).
"""

from __future__ import annotations

import json
import math
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .knownissues import classify_text
from .paths import data_dir

MAX_ENTRIES = 20_000
MAX_PROMPT_CHARS = 3_000
MIN_RECALL_SCORE = 0.6

_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fp_kind TEXT NOT NULL DEFAULT '',
  fingerprint TEXT NOT NULL DEFAULT '',
  core_json TEXT NOT NULL DEFAULT '{}',
  tokens_json TEXT NOT NULL DEFAULT '[]',
  subsystem TEXT NOT NULL DEFAULT '',
  fault_class TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  root_cause TEXT NOT NULL DEFAULT '',
  observations INTEGER NOT NULL DEFAULT 0,
  confidence REAL NOT NULL DEFAULT 0.5,
  status TEXT NOT NULL DEFAULT 'candidate',
  provenance_json TEXT NOT NULL DEFAULT '[]',
  first_seen TEXT NOT NULL DEFAULT '',
  last_seen TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  promoted_at TEXT NOT NULL DEFAULT '',
  hits INTEGER NOT NULL DEFAULT 0,
  UNIQUE(fp_kind, fingerprint)
);
CREATE TABLE IF NOT EXISTS memory_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  memory_id INTEGER,
  ts TEXT NOT NULL,
  action TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_memory_status ON memory(status);
"""


class MemoryError(Exception):
    pass


def default_db_path() -> Path:
    env = os.environ.get("DMESG_AGENT_MEMORY_DB", "").strip()
    return Path(env).expanduser() if env else data_dir() / "memory.db"


def resolve_db_path(cli_path: str | None = None) -> Path:
    if cli_path:
        return Path(cli_path)
    return default_db_path()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _connect(path: Path) -> sqlite3.Connection:
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        conn = sqlite3.connect(str(path), timeout=15)
    except OSError as e:
        raise MemoryError(f"cannot open memory store {path}: {e}") from e
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(_SCHEMA)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return conn


def _tokens(value) -> list[str]:
    if isinstance(value, list):
        return [str(t) for t in value if str(t).strip()]
    try:
        data = json.loads(value or "[]")
    except (TypeError, json.JSONDecodeError):
        return []
    return [str(t) for t in data if str(t).strip()] if isinstance(data, list) else []


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _event(conn, memory_id: int | None, action: str, detail: dict | None = None) -> None:
    conn.execute("INSERT INTO memory_events(memory_id, ts, action, detail_json) "
                 "VALUES(?,?,?,?)",
                 (memory_id, _now(), action, json.dumps(detail or {}, ensure_ascii=False)))


def _upsert(conn, entry: dict) -> None:
    """Insert or merge one entry; an existing promoted status is preserved."""
    row = conn.execute(
        "SELECT id, status, observations, provenance_json, tokens_json, core_json "
        "FROM memory WHERE fp_kind=? AND fingerprint=?",
        (entry["fp_kind"], entry["fingerprint"])).fetchone()
    provenance = json.dumps(entry.get("provenance") or [], ensure_ascii=False)
    if row is None:
        conn.execute(
            "INSERT INTO memory(fp_kind, fingerprint, core_json, tokens_json, subsystem, "
            "fault_class, severity, title, root_cause, observations, confidence, status, "
            "provenance_json, first_seen, last_seen, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (entry["fp_kind"], entry["fingerprint"], json.dumps(entry.get("core") or {}),
             json.dumps(entry.get("tokens") or []), entry.get("subsystem", ""),
             entry.get("fault_class", ""), entry.get("severity", ""),
             entry.get("title", ""), entry.get("root_cause", ""),
             int(entry.get("observations", 0)), float(entry.get("confidence", 0.5)),
             entry.get("status", "candidate"), provenance,
             entry.get("first_seen", ""), entry.get("last_seen", ""), _now()))
        _event(conn, None, "build", {"fingerprint": entry["fingerprint"],
                                     "title": entry.get("title", "")})
        return
    old_prov = []
    try:
        old_prov = json.loads(row["provenance_json"] or "[]")
    except json.JSONDecodeError:
        old_prov = []
    merged = {json.dumps(p, sort_keys=True, ensure_ascii=False): p
              for p in old_prov + (entry.get("provenance") or [])}
    # merge tokens (union) and prefer the richer core — never let a later,
    # sparser source degrade a previously good recall signal
    old_tokens = set(_tokens(row["tokens_json"]))
    old_core = {}
    try:
        old_core = json.loads(row["core_json"] or "{}")
    except json.JSONDecodeError:
        old_core = {}
    new_core = entry.get("core") or {}
    rich = new_core if len(new_core.get("sig") or []) >= len(old_core.get("sig") or []) \
        else old_core
    conn.execute(
        "UPDATE memory SET core_json=?, tokens_json=?, subsystem=?, fault_class=?, "
        "severity=COALESCE(NULLIF(?, ''), severity), title=?, root_cause=?, "
        "observations=MAX(observations, ?), confidence=MAX(confidence, ?), "
        "provenance_json=?, first_seen=CASE WHEN first_seen='' THEN ? "
        "WHEN ?<>'' AND ?<first_seen THEN ? ELSE first_seen END, "
        "last_seen=MAX(last_seen, ?) WHERE id=?",
        (json.dumps(rich), json.dumps(sorted(old_tokens | set(entry.get("tokens") or []))),
         entry.get("subsystem", ""), entry.get("fault_class", ""),
         entry.get("severity", ""), entry.get("title", ""), entry.get("root_cause", ""),
         int(entry.get("observations", 0)), float(entry.get("confidence", 0.5)),
         json.dumps(list(merged.values()), ensure_ascii=False),
         entry.get("first_seen", ""), entry.get("first_seen", ""),
         entry.get("first_seen", ""), entry.get("first_seen", ""),
         entry.get("last_seen", ""), row["id"]))
    _event(conn, row["id"], "merge", {"observations": entry.get("observations", 0)})


def build_from_cases(memory_db: Path, case_db: Path, *,
                     min_occurrences: int = 1,
                     statuses: tuple[str, ...] = ("confirmed", "fixed")) -> int:
    """Turn confirmed/fixed outcome cases into candidate memory entries."""
    if not Path(case_db).exists():
        raise MemoryError(f"case library not found: {case_db}")
    src = sqlite3.connect(str(case_db), timeout=15)
    src.row_factory = sqlite3.Row
    try:
        placeholders = ",".join("?" for _ in statuses)
        rows = src.execute(
            f"SELECT * FROM cases WHERE status IN ({placeholders}) "
            f"AND occurrences >= ? ORDER BY last_seen DESC",
            (*statuses, max(1, min_occurrences))).fetchall()
    except sqlite3.Error as e:
        raise MemoryError(f"cannot read case library: {e}") from e
    finally:
        src.close()

    conn = _connect(Path(memory_db))
    built = 0
    try:
        for row in rows:
            title = str(row["title"] or "").strip()
            root = str(row["root_cause"] or "").strip()
            cls = classify_text(title, root)
            fp = str(row["fingerprint"] or "").strip() or cls.fingerprint
            if not fp:
                continue
            base = 0.55 if row["status"] == "confirmed" else 0.5
            confidence = min(0.95, base + 0.05 * int(row["occurrences"] or 1))
            _upsert(conn, {
                "fp_kind": str(row["fp_kind"] or "evidence"),
                "fingerprint": fp,
                "core": json.loads(row["core_json"] or "{}"),
                "tokens": cls.tokens or _tokens(row["tokens_json"]),
                "subsystem": row["subsystem"] or cls.subsystem,
                "fault_class": cls.fault_class,
                "severity": row["severity"] or "",
                "title": title,
                "root_cause": root[:600],
                "observations": int(row["occurrences"] or 0),
                "confidence": confidence,
                "status": "candidate",
                "provenance": [{"source": "case", "case_id": row["id"],
                                "host": row["scope_host"],
                                "last_seen": row["last_seen"]}],
                "first_seen": row["first_seen"] or "",
                "last_seen": row["last_seen"] or "",
            })
            built += 1
        conn.commit()
    finally:
        conn.close()
    return built


def build_from_known_issues(memory_db: Path, known_db: Path, *,
                            min_confidence: float = 0.5) -> int:
    """Turn extracted known-issue records into candidate global memory entries."""
    if not Path(known_db).exists():
        raise MemoryError(f"known-issue store not found: {known_db}")
    src = sqlite3.connect(str(known_db), timeout=20)
    src.row_factory = sqlite3.Row
    try:
        rows = src.execute(
            "SELECT id, title, root_cause, subsystem, fault_class, fingerprint, "
            "core_json, tokens_json, confidence, source, source_id, status, source_date "
            "FROM known_issues WHERE root_cause <> '' AND confidence >= ? "
            "ORDER BY confidence DESC, id DESC", (min_confidence,)).fetchall()
    except sqlite3.Error as e:
        raise MemoryError(f"cannot read known-issue store: {e}") from e
    finally:
        src.close()

    conn = _connect(Path(memory_db))
    built = 0
    try:
        for row in rows:
            title = str(row["title"] or "").strip()
            root = str(row["root_cause"] or "").strip()
            cls = classify_text(title, root)
            fp = str(row["fingerprint"] or "").strip() or cls.fingerprint
            if not fp:
                continue
            _upsert(conn, {
                "fp_kind": "known-issue",
                "fingerprint": fp,
                "core": json.loads(row["core_json"] or "{}"),
                "tokens": _tokens(row["tokens_json"]) or cls.tokens,
                "subsystem": row["subsystem"] or cls.subsystem,
                "fault_class": row["fault_class"] or cls.fault_class,
                "severity": "",
                "title": title,
                "root_cause": root[:600],
                "observations": 1,
                "confidence": min(0.95, float(row["confidence"] or 0.5)),
                "status": "candidate",
                "provenance": [{"source": f"known-issue:{row['source']}",
                                "source_id": row["source_id"],
                                "status": row["status"],
                                "date": row["source_date"]}],
                "first_seen": row["source_date"] or "",
                "last_seen": row["source_date"] or "",
            })
            built += 1
        conn.commit()
    finally:
        conn.close()
    return built


# ---------------------------------------------------------------- recall

def _load_promoted(db_path: Path, include_candidates: bool = False) -> list[dict]:
    path = Path(db_path)
    if not path.exists():
        return []
    conn = _connect(path)
    try:
        where = "" if include_candidates else "WHERE status='promoted'"
        rows = conn.execute(
            f"SELECT * FROM memory {where} ORDER BY confidence DESC, observations DESC "
            f"LIMIT {MAX_ENTRIES}").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def recall(db_path: Path, lines: list[str], spans: list[tuple[int, int, str]],
           *, limit: int = 3, include_candidates: bool = False,
           min_score: float = MIN_RECALL_SCORE) -> tuple[str, list[dict]]:
    """Score memory entries against each suspicious block; return prompt text."""
    entries = _load_promoted(db_path, include_candidates)
    if not entries:
        return "", []
    best: dict[int, dict] = {}
    for start, end, tag in spans:
        text = "\n".join(lines[start - 1:end])[:20_000]
        if not text.strip():
            continue
        cls = classify_text("", text)
        tokens = set(cls.tokens)
        block_sigs = set((cls.core or {}).get("sig") or [])
        for entry in entries:
            et = set(_tokens(entry["tokens_json"]))
            try:
                entry_core = json.loads(entry["core_json"] or "{}")
            except json.JSONDecodeError:
                entry_core = {}
            entry_sigs = set(entry_core.get("sig") or [])
            score = 0.0
            reasons = []
            if cls.fingerprint and entry["fingerprint"] == cls.fingerprint:
                score += 1.0
                reasons.append("exact fingerprint")
            sig_sim = _jaccard(block_sigs, entry_sigs)
            if sig_sim:
                score += 0.8 * sig_sim
                reasons.append(f"signatures {sig_sim:.2f}")
            sim = _jaccard(tokens, et)
            if sim:
                score += 0.6 * sim
                reasons.append(f"tokens {sim:.2f}")
            if cls.fault_class and cls.fault_class == entry["fault_class"]:
                score += 0.3
                reasons.append("same fault class")
            if cls.subsystem and cls.subsystem == entry["subsystem"]:
                score += 0.2
                reasons.append("same subsystem")
            score += min(0.1, 0.01 * math.log1p(max(1, entry["observations"])))
            if score < min_score:
                continue
            match = dict(entry, score=round(score, 3), match=", ".join(reasons),
                         block=tag)
            prev = best.get(entry["id"])
            if prev is None or match["score"] > prev["score"]:
                best[entry["id"]] = match
    matches = sorted(best.values(), key=lambda m: m["score"], reverse=True)[:limit]
    return render_memory(matches), matches


def render_memory(matches: list[dict], max_chars: int = MAX_PROMPT_CHARS) -> str:
    if not matches:
        return ""
    parts = []
    for m in matches:
        title = " ".join(str(m.get("title", "")).split())[:140]
        parts.append(f"- #{m['id']} [{m.get('subsystem') or '?'}/"
                     f"{m.get('fault_class') or '?'}] {title} "
                     f"(match: {m.get('match', '')}; seen x{m.get('observations', 0)}; "
                     f"confidence {float(m.get('confidence', 0)):.2f})")
        if m.get("root_cause"):
            parts.append(f"  Prior root cause: {str(m['root_cause'])[:220]}")
        prov = []
        try:
            prov = json.loads(m.get("provenance_json") or "[]")
        except json.JSONDecodeError:
            pass
        if prov:
            bits = [str(p.get("source", "?")) for p in prov[:3] if isinstance(p, dict)]
            if bits:
                parts.append(f"  Outcome provenance: {', '.join(bits)}")
    text = "\n".join(parts)
    if len(text) > max_chars:
        text = text[:max_chars].rsplit("\n", 1)[0] + "\n... (memory truncated) ..."
    return text


def mark_hits(db_path: Path, matches: list[dict]) -> None:
    """Best-effort hit counters (never break a diagnosis)."""
    if not matches or not Path(db_path).exists():
        return
    try:
        conn = _connect(Path(db_path))
        try:
            conn.executemany("UPDATE memory SET hits=hits+1 WHERE id=?",
                             [(int(m["id"]),) for m in matches])
            conn.commit()
        finally:
            conn.close()
    except (MemoryError, sqlite3.Error):
        pass


# ------------------------------------------------------------- lifecycle

def set_status(db_path: Path, status: str, *, action: str,
               only_current: str | None = None, entry_id: int | None = None) -> int:
    conn = _connect(Path(db_path))
    try:
        clauses: list[str] = []
        params: list[object] = []
        if only_current:
            clauses.append("status=?")
            params.append(only_current)
        if entry_id is not None:
            clauses.append("id=?")
            params.append(int(entry_id))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        cur = conn.execute(
            f"UPDATE memory SET status=?, promoted_at=CASE WHEN ?='promoted' "
            f"THEN ? ELSE promoted_at END{where}",
            (status, status, _now(), *params))
        _event(conn, entry_id, action, {"count": cur.rowcount})
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def _run_metric(payload: dict, key: str, fallback: float = 0.0) -> float:
    """Conservative live metric from an eval result payload.

    Repeated runs: detection uses all-run detection; evidence/dismissal/noise use
    the worst run. A single-run payload falls back to its headline metrics.
    """
    runs = payload.get("runs") or []
    stability = payload.get("stability") or {}
    if key == "detect" and stability:
        total = int(stability.get("cases") or 0) or 1
        return float(stability.get("detected_all") or 0) / total
    mapping = {"detect": "detect_rate", "evidence": "evidence_rate",
               "dismissal": "dismissal_rate", "noise": "noise_rate"}
    field = mapping.get(key, key)
    if runs:
        values = [float((r.get("metrics") or {}).get(field, fallback)) for r in runs]
        return max(values) if key == "noise" else min(values)
    metrics = payload.get("metrics") or {}
    return float(metrics.get(field, fallback))


def _endpoint_healthy(payload: dict) -> bool:
    """False when every case in every run failed at the LLM layer.

    An endpoint outage (missing/wrong-site API key) produces all-MISSED
    payloads that must never be read as a model-quality result.
    """
    runs = payload.get("runs") or [payload]
    for run in runs:
        metrics = run.get("metrics") or run
        cases = int(metrics.get("cases") or 0)
        errors = int(metrics.get("llm_error_cases") or 0)
        if cases and errors < cases:
            return True
    return not any(int((r.get("metrics") or r).get("cases") or 0) for r in runs)


def compare_payloads(baseline: dict, candidate: dict,
                     noise_tolerance: float = 0.1) -> dict:
    """Gate: candidate must not regress detection/evidence or inflate noise."""
    before = {k: _run_metric(baseline, k) for k in
              ("detect", "evidence", "dismissal", "noise")}
    after = {k: _run_metric(candidate, k) for k in
             ("detect", "evidence", "dismissal", "noise")}
    checks = {
        "baseline_endpoint_ok": _endpoint_healthy(baseline),
        "candidate_endpoint_ok": _endpoint_healthy(candidate),
        "detect_not_worse": after["detect"] + 1e-9 >= before["detect"],
        "evidence_not_worse": after["evidence"] + 1e-9 >= before["evidence"],
        "dismissal_not_worse": after["dismissal"] + 1e-9 >= before["dismissal"],
        "noise_within_tolerance": after["noise"] <= before["noise"] + noise_tolerance + 1e-9,
    }
    return {"passed": all(checks.values()), "checks": checks,
            "baseline": before, "candidate": after,
            "noise_tolerance": noise_tolerance}


def stats(db_path: Path) -> dict:
    conn = _connect(Path(db_path))
    try:
        total = conn.execute("SELECT COUNT(*) FROM memory").fetchone()[0]
        rows = conn.execute("SELECT status, COUNT(*) AS n FROM memory GROUP BY status"
                            ).fetchall()
        subs = conn.execute(
            "SELECT COALESCE(NULLIF(subsystem,''),'unclassified') AS subsystem, "
            "COUNT(*) AS n FROM memory GROUP BY subsystem ORDER BY n DESC LIMIT 15"
        ).fetchall()
        return {"total": total, "by_status": {r["status"]: r["n"] for r in rows},
                "subsystems": [dict(r) for r in subs],
                "db": str(db_path)}
    finally:
        conn.close()


def list_entries(db_path: Path, *, status: str | None = None,
                 limit: int = 30) -> list[dict]:
    conn = _connect(Path(db_path))
    try:
        sql = ("SELECT id, status, subsystem, fault_class, severity, title, "
               "observations, confidence, hits, last_seen FROM memory")
        params: list = []
        if status:
            sql += " WHERE status=?"
            params.append(status)
        sql += " ORDER BY confidence DESC, observations DESC LIMIT ?"
        params.append(max(1, limit))
        return [dict(r) for r in conn.execute(sql, params)]
    finally:
        conn.close()
