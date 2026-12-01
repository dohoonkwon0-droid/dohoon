"""SQLite 저장과 조회 (기능05 검사 기록, 기능06 정책 설정)

보안 원칙: 비밀번호 원문과 해시값은 저장하지 않는다.
SQL은 문자열로 이어 붙이지 않고 ? 자리표시자만 쓴다 (SQL 인젝션 방지).
"""

import os
import sqlite3
from datetime import datetime

from checker import DEFAULT_POLICY, GRADE_ORDER

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "password_checker.db")


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """표가 없으면 만든다."""
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS history (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                checked_at   TEXT    NOT NULL,
                length       INTEGER NOT NULL,
                score        INTEGER NOT NULL,
                grade        TEXT    NOT NULL,
                passed       INTEGER NOT NULL,
                total        INTEGER NOT NULL,
                reasons      TEXT    NOT NULL,
                policy_label TEXT    NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS policy (
                id              INTEGER PRIMARY KEY CHECK (id = 1),
                min_length      INTEGER NOT NULL,
                require_upper   INTEGER NOT NULL,
                require_lower   INTEGER NOT NULL,
                require_digit   INTEGER NOT NULL,
                require_special INTEGER NOT NULL
            )
        """)


# ── 기능05 검사 기록 ───────────────────────────────────────
def add_history(length, score, grade, passed, total, reasons, policy_label):
    """비밀번호 원문은 인자로 받지도 않는다. reasons는 감점 종류만 (예: 연속 문자)."""
    with connect() as conn:
        conn.execute(
            "INSERT INTO history (checked_at, length, score, grade, passed, total, reasons, policy_label) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), length, score, grade,
             passed, total, ", ".join(reasons), policy_label),
        )


def list_history():
    with connect() as conn:
        return conn.execute("SELECT * FROM history ORDER BY id DESC").fetchall()


def delete_history(record_id):
    with connect() as conn:
        conn.execute("DELETE FROM history WHERE id = ?", (record_id,))


def clear_history():
    with connect() as conn:
        conn.execute("DELETE FROM history")


def grade_counts():
    """등급별 개수 (매우 약함 → 매우 강함 순서)"""
    with connect() as conn:
        rows = conn.execute("SELECT grade, COUNT(*) AS n FROM history GROUP BY grade").fetchall()
    found = {r["grade"]: r["n"] for r in rows}
    return [(g, found.get(g, 0)) for g in GRADE_ORDER]


# ── 기능06 정책 설정 ───────────────────────────────────────
def get_policy():
    """저장된 정책이 없으면 기본 정책을 돌려준다."""
    with connect() as conn:
        row = conn.execute("SELECT * FROM policy WHERE id = 1").fetchone()
    if row is None:
        return dict(DEFAULT_POLICY)
    return {
        "min_length": row["min_length"],
        "require_upper": bool(row["require_upper"]),
        "require_lower": bool(row["require_lower"]),
        "require_digit": bool(row["require_digit"]),
        "require_special": bool(row["require_special"]),
    }


def save_policy(policy):
    """정책은 한 줄(id=1)만 유지한다."""
    with connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO policy "
            "(id, min_length, require_upper, require_lower, require_digit, require_special) "
            "VALUES (1, ?, ?, ?, ?, ?)",
            (policy["min_length"], int(policy["require_upper"]), int(policy["require_lower"]),
             int(policy["require_digit"]), int(policy["require_special"])),
        )


def reset_policy():
    with connect() as conn:
        conn.execute("DELETE FROM policy")
