"""SQLite database layer using 100% parameterized queries to prevent SQL injection."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def utc_now_iso() -> str:
    """Return current UTC timestamp as ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_db_path() -> Path:
    configured = os.environ.get("DATABASE_PATH", "").strip()
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parent / "data" / "auth.db"


@contextmanager
def get_connection(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    target = db_path or get_db_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    """Create tables and indexes idempotently."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                totp_secret TEXT,
                pending_totp_secret TEXT,
                two_fa_enabled INTEGER NOT NULL DEFAULT 0 CHECK (two_fa_enabled IN (0, 1)),
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                created_at TEXT NOT NULL,
                last_login_at TEXT
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
                ip_address TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS backup_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                code_hash TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
                used_at TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username_attempted TEXT,
                event_type TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
            CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
            CREATE INDEX IF NOT EXISTS idx_backup_codes_user_id ON backup_codes(user_id);
            """
        )
        conn.commit()


def create_user(
    username: str,
    email: str,
    password_hash: str,
    db_path: Path | None = None,
) -> int:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (username, email.lower(), password_hash, now),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_user_by_identifier(
    identifier: str, db_path: Path | None = None
) -> sqlite3.Row | None:
    """Lookup user safely by username OR email using parameterized placeholders."""
    cleaned = identifier.strip()
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT * FROM users
            WHERE username = ? OR email = ?
            LIMIT 1
            """,
            (cleaned, cleaned.lower()),
        ).fetchone()
    return row


def get_user_by_id(user_id: int, db_path: Path | None = None) -> sqlite3.Row | None:
    with get_connection(db_path) as conn:
        return conn.execute(
            "SELECT * FROM users WHERE id = ? LIMIT 1",
            (user_id,),
        ).fetchone()


def username_or_email_exists(
    username: str, email: str, db_path: Path | None = None
) -> tuple[bool, bool]:
    with get_connection(db_path) as conn:
        u_row = conn.execute(
            "SELECT 1 FROM users WHERE username = ? LIMIT 1",
            (username,),
        ).fetchone()
        e_row = conn.execute(
            "SELECT 1 FROM users WHERE email = ? LIMIT 1",
            (email.lower(),),
        ).fetchone()
    return (u_row is not None, e_row is not None)


def record_failed_login(
    user_id: int,
    new_attempts: int,
    locked_until: str | None,
    db_path: Path | None = None,
) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE users
            SET failed_attempts = ?, locked_until = ?
            WHERE id = ?
            """,
            (new_attempts, locked_until, user_id),
        )
        conn.commit()


def record_successful_login(user_id: int, db_path: Path | None = None) -> None:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE users
            SET failed_attempts = 0, locked_until = NULL, last_login_at = ?
            WHERE id = ?
            """,
            (now, user_id),
        )
        conn.commit()


def update_password(
    user_id: int, new_password_hash: str, db_path: Path | None = None
) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_password_hash, user_id),
        )
        conn.commit()


def set_pending_totp_secret(
    user_id: int, secret: str, db_path: Path | None = None
) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE users SET pending_totp_secret = ? WHERE id = ?",
            (secret, user_id),
        )
        conn.commit()


def enable_two_fa(
    user_id: int,
    secret: str,
    hashed_backup_codes: list[str],
    db_path: Path | None = None,
) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE users
            SET totp_secret = ?, pending_totp_secret = NULL, two_fa_enabled = 1
            WHERE id = ?
            """,
            (secret, user_id),
        )
        conn.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
        conn.executemany(
            "INSERT INTO backup_codes (user_id, code_hash, used) VALUES (?, ?, 0)",
            [(user_id, ch) for ch in hashed_backup_codes],
        )
        conn.commit()


def disable_two_fa(user_id: int, db_path: Path | None = None) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE users
            SET totp_secret = NULL, pending_totp_secret = NULL, two_fa_enabled = 0
            WHERE id = ?
            """,
            (user_id,),
        )
        conn.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))
        conn.commit()


def get_unused_backup_codes(
    user_id: int, db_path: Path | None = None
) -> list[sqlite3.Row]:
    with get_connection(db_path) as conn:
        return conn.execute(
            """
            SELECT id, code_hash FROM backup_codes
            WHERE user_id = ? AND used = 0
            """,
            (user_id,),
        ).fetchall()


def mark_backup_code_used(code_id: int, db_path: Path | None = None) -> None:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE backup_codes SET used = 1, used_at = ? WHERE id = ?",
            (now, code_id),
        )
        conn.commit()


def count_unused_backup_codes(user_id: int, db_path: Path | None = None) -> int:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM backup_codes WHERE user_id = ? AND used = 0",
            (user_id,),
        ).fetchone()
    return int(row["cnt"]) if row else 0


def create_session(
    token_hash: str,
    user_id: int,
    ip_address: str,
    user_agent: str,
    expires_at: str,
    db_path: Path | None = None,
) -> int:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        # Opportunistically purge expired sessions
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        cursor = conn.execute(
            """
            INSERT INTO sessions (token_hash, user_id, ip_address, user_agent, created_at, last_seen_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (token_hash, user_id, ip_address, user_agent[:255], now, now, expires_at),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_active_session(
    token_hash: str, db_path: Path | None = None
) -> sqlite3.Row | None:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT s.id AS session_id, s.token_hash, s.user_id, s.ip_address, s.user_agent,
                   s.created_at AS session_created_at, s.last_seen_at, s.expires_at,
                   u.username, u.email, u.two_fa_enabled, u.created_at AS user_created_at,
                   u.last_login_at
            FROM sessions s
            INNER JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ?
            LIMIT 1
            """,
            (token_hash, now),
        ).fetchone()
        if row:
            conn.execute(
                "UPDATE sessions SET last_seen_at = ? WHERE id = ?",
                (now, row["session_id"]),
            )
            conn.commit()
    return row


def list_user_sessions(
    user_id: int, db_path: Path | None = None
) -> list[sqlite3.Row]:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        return conn.execute(
            """
            SELECT id, token_hash, ip_address, user_agent, created_at, last_seen_at, expires_at
            FROM sessions
            WHERE user_id = ? AND expires_at > ?
            ORDER BY last_seen_at DESC
            """,
            (user_id, now),
        ).fetchall()


def delete_session_by_token_hash(
    token_hash: str, db_path: Path | None = None
) -> None:
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        conn.commit()


def delete_session_by_id_for_user(
    session_id: int, user_id: int, db_path: Path | None = None
) -> bool:
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM sessions WHERE id = ? AND user_id = ?",
            (session_id, user_id),
        )
        conn.commit()
        return cursor.rowcount > 0


def delete_all_user_sessions(
    user_id: int, keep_token_hash: str | None = None, db_path: Path | None = None
) -> int:
    with get_connection(db_path) as conn:
        if keep_token_hash:
            cursor = conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                (user_id, keep_token_hash),
            )
        else:
            cursor = conn.execute(
                "DELETE FROM sessions WHERE user_id = ?",
                (user_id,),
            )
        conn.commit()
        return cursor.rowcount


def log_audit_event(
    event_type: str,
    ip_address: str,
    user_id: int | None = None,
    username_attempted: str | None = None,
    details: str | None = None,
    db_path: Path | None = None,
) -> None:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (user_id, username_attempted, event_type, ip_address, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                (username_attempted or "")[:120] or None,
                event_type[:64],
                ip_address[:64],
                (details or "")[:255] or None,
                now,
            ),
        )
        conn.commit()


def get_recent_audit_logs(
    user_id: int, limit: int = 12, db_path: Path | None = None
) -> list[sqlite3.Row]:
    safe_limit = max(1, min(int(limit), 50))
    with get_connection(db_path) as conn:
        return conn.execute(
            """
            SELECT event_type, ip_address, details, created_at
            FROM audit_logs
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (user_id, safe_limit),
        ).fetchall()


def get_stats(db_path: Path | None = None) -> dict[str, Any]:
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        users_count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        twofa_count = conn.execute(
            "SELECT COUNT(*) AS c FROM users WHERE two_fa_enabled = 1"
        ).fetchone()["c"]
        active_sessions = conn.execute(
            "SELECT COUNT(*) AS c FROM sessions WHERE expires_at > ?", (now,)
        ).fetchone()["c"]
    return {
        "users": int(users_count),
        "two_fa_users": int(twofa_count),
        "active_sessions": int(active_sessions),
    }
