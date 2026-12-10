"""Skill crystallization: a confirmed case exports as a markdown recipe."""

from __future__ import annotations

from dmesg_agent.knowledge import _connect
from dmesg_agent.skills import build_skills, render_skill, skills_main


def _make_confirmed(db_path, **kw):
    conn = _connect(db_path)
    conn.execute(
        "INSERT INTO cases(scope_host, fp_kind, fingerprint, core_json, tokens_json, "
        "title, subsystem, severity, status, root_cause, first_seen, last_seen, "
        "kernel, occurrences, promoted_via) "
        "VALUES('h1','evidence','fp1','{}','[\"ata1.00\",\"fpdma\"]',"
        "'ata link fault','storage','critical','confirmed',"
        "'SATA link flapped; cable suspect','2026-12-01T00:00:00Z',"
        "'2026-12-10T00:00:00Z','6.12.11',3,'auto:2 runs, evidence 100%')")
    cid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    conn.execute(
        "INSERT INTO occurrences(case_id, run_uuid, ts, kernel, tier, score, "
        "evidence_json, evidence_pass) VALUES(?,?,?,?,?,?,?,1)",
        (cid, "r1", "2026-12-10T00:00:00Z", "6.12.11", "exact", 1.0,
         '["[ 12.0] ata1.00: failed command: READ FPDMA QUEUED"]'))
    conn.commit()
    conn.close()
    return cid


def test_render_skill_sections(tmp_path):
    db = tmp_path / "kb.db"
    _make_confirmed(db)
    conn = _connect(db)
    case = dict(conn.execute(
        "SELECT c.id, c.scope_host, c.title, c.subsystem, c.severity, "
        "c.root_cause, c.kernel, c.occurrences, c.last_seen, c.promoted_via, "
        "c.tokens_json, (SELECT o.evidence_json FROM occurrences o "
        "WHERE o.case_id=c.id AND o.evidence_json != '[]' "
        "ORDER BY o.id DESC LIMIT 1) AS evidence_json FROM cases c").fetchone())
    conn.close()
    text = render_skill(case)
    assert "# Skill: ata link fault" in text
    assert "SATA link flapped; cable suspect" in text
    assert "> [ 12.0] ata1.00: failed command: READ FPDMA QUEUED" in text
    assert "smartctl" in text          # the storage collection recipe
    assert "- `ata1.00`" in text       # trigger tokens


def test_build_and_cli(tmp_path):
    db = tmp_path / "kb.db"
    _make_confirmed(db)
    out = tmp_path / "skills"
    summary = build_skills(db_path=db, out_dir=out)
    assert summary["written"] == 1 and summary["cases"] == 1
    files = list(out.glob("case-*.md"))
    assert len(files) == 1
    assert files[0].read_text().startswith("# Skill: ata link fault")
    assert (out / files[0].name).stat().st_mode & 0o077 == 0
    assert skills_main(["--db", str(db), "list"]) == 0
    assert skills_main(["--db", str(db), "show", "1"]) == 0
    assert skills_main(["--db", str(db), "show", "99"]) == 1
    assert skills_main(["--db", str(db), "build", "--out", str(out)]) == 0


def test_no_confirmed_cases(tmp_path):
    db = tmp_path / "empty.db"
    _connect(db).close()
    summary = build_skills(db_path=db, out_dir=tmp_path / "skills")
    assert summary == {"cases": 0, "written": 0, "dir": str(tmp_path / "skills")}
