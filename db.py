#!/usr/bin/env python3
"""SQLite store for DNS Security Checker results."""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "dns_checks.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS checks (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               domain TEXT, score INTEGER, grade TEXT,
               checks_json TEXT,
               created_at TEXT DEFAULT (datetime('now')))"""
    )
    conn.commit()
    return conn


def save_check(result, path=None):
    """Save a check result (from dns_checker.analyze_records)."""
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO checks (domain, score, grade, checks_json)"
        " VALUES (?, ?, ?, ?)",
        (result["domain"], result["score"], result["grade"],
         json.dumps(result["checks"], ensure_ascii=False)))
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return row_id


def list_checks(limit=100, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, domain, score, grade, created_at FROM checks"
        " ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    cols = ["id", "domain", "score", "grade", "created_at"]
    return [dict(zip(cols, r)) for r in rows]


def get_check(check_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, domain, score, grade, checks_json, created_at"
        " FROM checks WHERE id=?", (check_id,)).fetchone()
    conn.close()
    if not row:
        return None
    result = {"id": row[0], "domain": row[1], "score": row[2],
              "grade": row[3], "checks": json.loads(row[4]),
              "checked_at": row[5]}
    result["issues"] = [c for c in result["checks"]
                        if c["status"] != "pass"]
    return result


def stats(path=None):
    conn = get_db(path)
    total = conn.execute("SELECT COUNT(*) FROM checks").fetchone()[0]
    avg = conn.execute("SELECT AVG(score) FROM checks").fetchone()[0]
    best = conn.execute("SELECT MAX(score) FROM checks").fetchone()[0]
    conn.close()
    return {"total": total,
            "average_score": round(avg, 1) if avg is not None else None,
            "best_score": best}


def clear_all(path=None):
    conn = get_db(path)
    conn.execute("DELETE FROM checks")
    conn.commit()
    conn.close()
