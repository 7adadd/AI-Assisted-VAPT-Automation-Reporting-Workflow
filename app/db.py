"""Persistent, local-only engagement store (SQLite, stdlib only).

Schema (lab/aegis_vapt.db by default, override with VAPT_DB_PATH or configure()):

    engagements(id, name, client_or_lab, notes, scope_text, scope_platform,
                active_authorized, authorization_at, created_at, updated_at)
    artifacts(id, engagement_id, filename, artifact_type, raw_content, files_json, sha256,
              size_bytes, extracted_facts_json, warnings_json, stage1_ms, uploaded_at, analyzed_at)
    findings(id, engagement_id, artifact_id, finding_key, rule_id, title, severity, confidence,
             cvss_vector, cvss_score, cwe_owasp, evidence_file, evidence_line_start,
             evidence_line_end, evidence_snippet, evidence_json, asset, impact, remediation,
             source_type, collection_type, review_status, analyst_notes, grounding_status, ai_fields_json,
             created_at, updated_at)
    active_commands(id, engagement_id, run_id, tool, target, command_text, status, exit_code,
                    output_file, error, created_at, started_at, finished_at)

Re-analysing an artifact upserts findings by their deterministic ``finding_key``
(sha256 of track + title + evidence) and never discards analyst review state.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB_PATH = ROOT / "lab" / "aegis_vapt.db"
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SOURCE_TYPES = ("Deterministic", "AI-Enriched")
REVIEW_STATUSES = ("Pending", "Verified", "Needs Edit", "Hallucination")
EDITABLE_FIELDS = {"title", "severity", "cvss_vector", "cvss_score", "cwe_owasp", "impact",
                   "remediation", "review_status", "analyst_notes", "confidence"}

_path: Path | None = None
_init_lock = threading.Lock()
_initialized: set[str] = set()

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS engagements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 200),
    client_or_lab TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    scope_text TEXT NOT NULL DEFAULT '',
    scope_platform TEXT NOT NULL DEFAULT '',
    active_authorized INTEGER NOT NULL DEFAULT 0,
    authorization_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    raw_content TEXT NOT NULL,
    files_json TEXT,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    extracted_facts_json TEXT NOT NULL DEFAULT '{{}}',
    warnings_json TEXT NOT NULL DEFAULT '[]',
    stage1_ms REAL,
    uploaded_at TEXT NOT NULL,
    analyzed_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_artifact_hash ON artifacts(engagement_id, sha256);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    finding_key TEXT NOT NULL,
    rule_id TEXT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN {SEVERITIES}),
    confidence TEXT,
    cvss_vector TEXT,
    cvss_score REAL,
    cwe_owasp TEXT,
    evidence_file TEXT,
    evidence_line_start INTEGER,
    evidence_line_end INTEGER,
    evidence_snippet TEXT,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    asset TEXT,
    impact TEXT,
    remediation TEXT,
    source_type TEXT NOT NULL DEFAULT 'Deterministic' CHECK (source_type IN {SOURCE_TYPES}),
    collection_type TEXT NOT NULL DEFAULT 'Uploaded',
    review_status TEXT NOT NULL DEFAULT 'Pending' CHECK (review_status IN {REVIEW_STATUSES}),
    analyst_notes TEXT NOT NULL DEFAULT '',
    grounding_status TEXT,
    ai_fields_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (artifact_id, finding_key)
);
CREATE INDEX IF NOT EXISTS ix_findings_engagement ON findings(engagement_id, review_status);
CREATE TABLE IF NOT EXISTS active_commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id INTEGER NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    command_text TEXT NOT NULL,
    status TEXT NOT NULL,
    exit_code INTEGER,
    output_file TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_active_commands_engagement ON active_commands(engagement_id, id);
"""


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def configure(path: str | os.PathLike | None) -> Path:
    """Point the store at another file (tests use a temporary database)."""
    global _path
    _path = Path(path) if path else None
    return db_path()


def db_path() -> Path:
    return _path or Path(os.environ.get("VAPT_DB_PATH") or DEFAULT_DB_PATH)


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        key = str(path.resolve())
        if key not in _initialized:
            with _init_lock:
                if key not in _initialized:
                    conn.execute("PRAGMA journal_mode = WAL")
                    conn.executescript(SCHEMA)
                    # CREATE TABLE IF NOT EXISTS does not add new columns to existing labs.
                    engagement_columns = {r["name"] for r in conn.execute("PRAGMA table_info(engagements)")}
                    for name, definition in (
                        ("scope_text", "TEXT NOT NULL DEFAULT ''"),
                        ("scope_platform", "TEXT NOT NULL DEFAULT ''"),
                        ("active_authorized", "INTEGER NOT NULL DEFAULT 0"),
                        ("authorization_at", "TEXT"),
                    ):
                        if name not in engagement_columns:
                            conn.execute(f"ALTER TABLE engagements ADD COLUMN {name} {definition}")
                    finding_columns = {r["name"] for r in conn.execute("PRAGMA table_info(findings)")}
                    if "collection_type" not in finding_columns:
                        conn.execute("ALTER TABLE findings ADD COLUMN collection_type TEXT NOT NULL DEFAULT 'Uploaded'")
                    _initialized.add(key)
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _row(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    out = dict(row)
    for key in ("evidence_json", "ai_fields_json", "warnings_json", "extracted_facts_json", "files_json"):
        if key in out and out[key] is not None:
            try:
                out[key[:-5]] = json.loads(out.pop(key))
            except (TypeError, ValueError):
                out[key[:-5]] = None
                out.pop(key, None)
    return out


# ------------------------------------------------------------------ engagements
def create_engagement(name: str, client_or_lab: str = "", notes: str = "") -> dict:
    name = (name or "").strip()
    if not name or len(name) > 200:
        raise ValueError("Engagement name is required (1-200 characters)")
    stamp = now()
    with connect() as conn:
        cur = conn.execute("INSERT INTO engagements(name, client_or_lab, notes, created_at, updated_at) "
                           "VALUES (?, ?, ?, ?, ?)", (name, (client_or_lab or "").strip()[:200],
                                                      (notes or "")[:20000], stamp, stamp))
        return get_engagement(cur.lastrowid, conn=conn)


def _counts(conn: sqlite3.Connection, engagement_id: int) -> dict:
    sev = {s: 0 for s in SEVERITIES}
    review = {s: 0 for s in REVIEW_STATUSES}
    for row in conn.execute("SELECT severity, review_status, COUNT(*) n FROM findings WHERE engagement_id=? "
                            "GROUP BY severity, review_status", (engagement_id,)):
        sev[row["severity"]] += row["n"]
        review[row["review_status"]] += row["n"]
    artifacts = conn.execute("SELECT COUNT(*) FROM artifacts WHERE engagement_id=?", (engagement_id,)).fetchone()[0]
    return {"artifacts": artifacts, "findings": sum(sev.values()), "by_severity": sev, "by_review_status": review}


def list_engagements() -> list[dict]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM engagements ORDER BY updated_at DESC, id DESC").fetchall()
        return [{**dict(r), "counts": _counts(conn, r["id"])} for r in rows]


def get_engagement(engagement_id: int, conn: sqlite3.Connection | None = None, with_children: bool = False) -> dict | None:
    if conn is None:
        with connect() as c:
            return get_engagement(engagement_id, c, with_children)
    row = conn.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
    if row is None:
        return None
    out = {**dict(row), "counts": _counts(conn, engagement_id)}
    if with_children:
        out["artifacts"] = [_row(r) for r in conn.execute(
            "SELECT id, engagement_id, filename, artifact_type, sha256, size_bytes, warnings_json, stage1_ms, "
            "uploaded_at, analyzed_at FROM artifacts WHERE engagement_id=? ORDER BY id", (engagement_id,))]
        out["findings"] = list_findings(engagement_id, conn=conn)
        out["active_commands"] = [dict(r) for r in conn.execute(
            "SELECT * FROM active_commands WHERE engagement_id=? ORDER BY id DESC LIMIT 100", (engagement_id,))]
        out["active_ready"] = bool(out.get("active_authorized") and out.get("scope_text"))
    return out


def delete_engagement(engagement_id: int) -> bool:
    with connect() as conn:
        return conn.execute("DELETE FROM engagements WHERE id=?", (engagement_id,)).rowcount > 0


def _touch(conn: sqlite3.Connection, engagement_id: int) -> None:
    conn.execute("UPDATE engagements SET updated_at=? WHERE id=?", (now(), engagement_id))


# ------------------------------------------------------------------ artifacts
def add_artifact(engagement_id: int, filename: str, artifact_type: str, raw_content: str,
                 sha256: str, files: dict[str, str] | None = None) -> tuple[dict, bool]:
    """Insert an artifact; returns (artifact, created). Identical content is deduplicated per engagement."""
    with connect() as conn:
        if conn.execute("SELECT 1 FROM engagements WHERE id=?", (engagement_id,)).fetchone() is None:
            raise LookupError("Engagement not found")
        existing = conn.execute("SELECT id FROM artifacts WHERE engagement_id=? AND sha256=?",
                                (engagement_id, sha256)).fetchone()
        if existing:
            return get_artifact(existing["id"], conn=conn), False
        size = len(raw_content.encode("utf-8")) + sum(len(v.encode("utf-8")) for v in (files or {}).values())
        cur = conn.execute(
            "INSERT INTO artifacts(engagement_id, filename, artifact_type, raw_content, files_json, sha256, size_bytes, "
            "uploaded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (engagement_id, filename, artifact_type, raw_content, json.dumps(files) if files else None,
             sha256, size, now()))
        _touch(conn, engagement_id)
        return get_artifact(cur.lastrowid, conn=conn), True


def get_artifact(artifact_id: int, conn: sqlite3.Connection | None = None, include_raw: bool = False) -> dict | None:
    if conn is None:
        with connect() as c:
            return get_artifact(artifact_id, c, include_raw)
    cols = "*" if include_raw else ("id, engagement_id, filename, artifact_type, sha256, size_bytes, "
                                    "extracted_facts_json, warnings_json, stage1_ms, uploaded_at, analyzed_at")
    return _row(conn.execute(f"SELECT {cols} FROM artifacts WHERE id=?", (artifact_id,)).fetchone())


def list_artifacts(engagement_id: int, artifact_type: str | None = None, include_raw: bool = False) -> list[dict]:
    with connect() as conn:
        ids = [r["id"] for r in conn.execute(
            "SELECT id FROM artifacts WHERE engagement_id=?" + (" AND artifact_type=?" if artifact_type else "") + " ORDER BY id",
            (engagement_id, artifact_type) if artifact_type else (engagement_id,))]
        return [get_artifact(i, conn=conn, include_raw=include_raw) for i in ids]


def save_stage1(artifact_id: int, extracted: dict) -> list[dict]:
    """Persist deterministic results; keeps analyst review state of existing findings."""
    stamp = now()
    with connect() as conn:
        art = conn.execute("SELECT engagement_id FROM artifacts WHERE id=?", (artifact_id,)).fetchone()
        if art is None:
            raise LookupError("Artifact not found")
        engagement_id = art["engagement_id"]
        conn.execute("UPDATE artifacts SET extracted_facts_json=?, warnings_json=?, stage1_ms=?, analyzed_at=?, "
                     "artifact_type=? WHERE id=?",
                     (json.dumps(extracted.get("facts", {}), default=str), json.dumps(extracted.get("warnings", [])),
                      extracted.get("stage1_ms"), stamp, extracted.get("artifact_type"), artifact_id))
        keys = []
        for f in extracted.get("findings", []):
            keys.append(f["id"])
            conn.execute(
                """INSERT INTO findings(engagement_id, artifact_id, finding_key, rule_id, title, severity, confidence,
                       cvss_vector, cvss_score, cwe_owasp, evidence_file, evidence_line_start, evidence_line_end,
                       evidence_snippet, evidence_json, asset, impact, remediation, source_type, collection_type, grounding_status,
                       ai_fields_json, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(artifact_id, finding_key) DO UPDATE SET
                       rule_id=excluded.rule_id, confidence=excluded.confidence,
                       evidence_json=excluded.evidence_json, collection_type=excluded.collection_type,
                       grounding_status=excluded.grounding_status, updated_at=excluded.updated_at""",
                (engagement_id, artifact_id, f["id"], f.get("rule_id"), f["title"], f["severity"], f.get("confidence"),
                 f.get("cvss_vector"), f.get("cvss_score"), f.get("cwe_or_owasp"), f.get("evidence_file"),
                 f.get("evidence_line_start"), f.get("evidence_line_end"), f.get("evidence_snippet"),
                 json.dumps(f.get("evidence", [])), f.get("asset"), f.get("impact"), f.get("remediation"),
                 f.get("source_type", "Deterministic"), f.get("collection_type", "Uploaded"), f.get("grounding_status"),
                 json.dumps(f.get("ai_fields", [])), stamp, stamp))
        # Drop untouched findings a newer engine version no longer produces; reviewed ones stay.
        if keys:
            marks = ",".join("?" * len(keys))
            conn.execute(f"DELETE FROM findings WHERE artifact_id=? AND review_status='Pending' "
                         f"AND finding_key NOT IN ({marks})", (artifact_id, *keys))
        else:
            conn.execute("DELETE FROM findings WHERE artifact_id=? AND review_status='Pending'", (artifact_id,))
        _touch(conn, engagement_id)
        return list_findings(engagement_id, artifact_id=artifact_id, conn=conn)


def save_enrichment(artifact_id: int, finding_key: str, finding: dict) -> dict | None:
    """Store validated Stage 2 text, but never over an analyst-reviewed finding."""
    with connect() as conn:
        conn.execute(
            "UPDATE findings SET impact=?, remediation=?, cwe_owasp=?, source_type='AI-Enriched', ai_fields_json=?, "
            "updated_at=? WHERE artifact_id=? AND finding_key=? AND review_status='Pending'",
            (finding.get("impact"), finding.get("remediation"), finding.get("cwe_or_owasp"),
             json.dumps(finding.get("ai_fields", [])), now(), artifact_id, finding_key))
        return _row(conn.execute("SELECT * FROM findings WHERE artifact_id=? AND finding_key=?",
                                 (artifact_id, finding_key)).fetchone())


# ------------------------------------------------------------------ findings
def list_findings(engagement_id: int, artifact_id: int | None = None, review_status: str | None = None,
                  conn: sqlite3.Connection | None = None) -> list[dict]:
    if conn is None:
        with connect() as c:
            return list_findings(engagement_id, artifact_id, review_status, c)
    sql = "SELECT * FROM findings WHERE engagement_id=?"
    args: list[Any] = [engagement_id]
    if artifact_id is not None:
        sql += " AND artifact_id=?"
        args.append(artifact_id)
    if review_status:
        sql += " AND review_status=?"
        args.append(review_status)
    sql += (" ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 "
            "WHEN 'Low' THEN 3 ELSE 4 END, COALESCE(cvss_score, 0) DESC, id")
    return [_row(r) for r in conn.execute(sql, args)]


def get_finding(finding_id: int) -> dict | None:
    with connect() as conn:
        return _row(conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone())


def update_finding(finding_id: int, changes: dict) -> dict | None:
    unknown = set(changes) - EDITABLE_FIELDS
    if unknown:
        raise ValueError(f"Fields not editable: {', '.join(sorted(unknown))}")
    if "severity" in changes and changes["severity"] not in SEVERITIES:
        raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
    if "review_status" in changes and changes["review_status"] not in REVIEW_STATUSES:
        raise ValueError(f"review_status must be one of {', '.join(REVIEW_STATUSES)}")
    for key in ("title", "impact", "remediation", "analyst_notes", "cwe_owasp"):
        if key in changes and changes[key] is not None and not isinstance(changes[key], str):
            raise ValueError(f"{key} must be text")
    if "title" in changes and not (changes["title"] or "").strip():
        raise ValueError("title cannot be empty")
    if not changes:
        return get_finding(finding_id)
    with connect() as conn:
        row = conn.execute("SELECT engagement_id FROM findings WHERE id=?", (finding_id,)).fetchone()
        if row is None:
            return None
        sets = ", ".join(f"{k}=?" for k in changes)
        conn.execute(f"UPDATE findings SET {sets}, updated_at=? WHERE id=?", (*changes.values(), now(), finding_id))
        _touch(conn, row["engagement_id"])
        return _row(conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone())


def review_stats(engagement_id: int) -> dict:
    with connect() as conn:
        counts = _counts(conn, engagement_id)
        by_source = {r["source_type"]: r["n"] for r in conn.execute(
            "SELECT source_type, COUNT(*) n FROM findings WHERE engagement_id=? GROUP BY source_type", (engagement_id,))}
        by_collection = {r["collection_type"]: r["n"] for r in conn.execute(
            "SELECT collection_type, COUNT(*) n FROM findings WHERE engagement_id=? GROUP BY collection_type", (engagement_id,))}
        return {**counts, "by_source_type": by_source, "by_collection_type": by_collection}


# ------------------------------------------------------------- active mode
def save_active_authorization(engagement_id: int, scope_text: str, platform: str) -> dict:
    """Persist an already-validated scope and a fresh explicit authorization timestamp."""
    with connect() as conn:
        if conn.execute("SELECT 1 FROM engagements WHERE id=?", (engagement_id,)).fetchone() is None:
            raise LookupError("Engagement not found")
        conn.execute("UPDATE engagements SET scope_text=?, scope_platform=?, active_authorized=1, "
                     "authorization_at=?, updated_at=? WHERE id=?",
                     (scope_text, platform.strip()[:80], now(), now(), engagement_id))
        return get_engagement(engagement_id, conn=conn)


def start_active_command(engagement_id: int, run_id: str, tool: str, target: str,
                         command_text: str, status: str = "Running", error: str | None = None) -> int:
    with connect() as conn:
        stamp = now()
        cur = conn.execute(
            "INSERT INTO active_commands(engagement_id, run_id, tool, target, command_text, status, error, "
            "created_at, started_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (engagement_id, run_id, tool[:40], target[:2000], command_text[:12000], status[:30],
             (error or "")[:2000] or None, stamp, stamp if status == "Running" else None))
        _touch(conn, engagement_id)
        return int(cur.lastrowid)


def finish_active_command(command_id: int, status: str, exit_code: int | None = None,
                          output_file: str | None = None, error: str | None = None) -> None:
    with connect() as conn:
        conn.execute("UPDATE active_commands SET status=?, exit_code=?, output_file=?, error=?, finished_at=? WHERE id=?",
                     (status[:30], exit_code, output_file, (error or "")[:2000] or None, now(), command_id))


def list_active_commands(engagement_id: int, limit: int = 200) -> list[dict]:
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM active_commands WHERE engagement_id=? ORDER BY id DESC LIMIT ?",
            (engagement_id, max(1, min(int(limit), 1000))))]


def iter_rows(rows: Iterable[sqlite3.Row]) -> list[dict]:
    return [_row(r) for r in rows]
