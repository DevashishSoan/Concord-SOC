"""
Concord — SQLite State Store

Tracks incident lifecycle and per-agent status so the dashboard
and all processes share a single, file-based source of truth.
No Redis or external services required.
"""
from __future__ import annotations

import sqlite3
import json
import os
from datetime import datetime, timezone
from typing import Optional
from pathlib import Path

DB_PATH = os.getenv("CONCORD_DB_PATH", "concord.db")

AGENT_STATES = ("dormant", "active", "complete", "error")
INCIDENT_STATES = ("open", "triaged", "investigated", "contained",
                   "pending_approval", "approved", "closed")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create tables if they don't exist."""
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    with _connect() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                room_id     TEXT,
                state       TEXT NOT NULL DEFAULT 'open',
                alert_json  TEXT,
                created_at  TEXT NOT NULL,
                updated_at  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS agent_statuses (
                incident_id TEXT NOT NULL,
                agent       TEXT NOT NULL,
                state       TEXT NOT NULL DEFAULT 'dormant',
                updated_at  TEXT NOT NULL,
                PRIMARY KEY (incident_id, agent)
            );

            CREATE TABLE IF NOT EXISTS room_messages (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                author      TEXT NOT NULL,
                content     TEXT NOT NULL,
                posted_at   TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS groq_rate_limit (
                ts REAL NOT NULL
            );
        """)
        # Clear stale rate-limit timestamps from previous runs so old entries
        # don't count against the fresh 60-second window after a restart.
        import time as _time
        conn.execute(
            "DELETE FROM groq_rate_limit WHERE ts < ?",
            (_time.time() - 60.0,),
        )


# ── Incident helpers ──────────────────────────────────────────────────────

def create_incident(incident_id: str, alert: dict) -> None:
    now = _now()
    with _connect() as conn:
        conn.execute(
            """INSERT OR IGNORE INTO incidents
               (incident_id, state, alert_json, created_at, updated_at)
               VALUES (?, 'open', ?, ?, ?)""",
            (incident_id, json.dumps(alert), now, now),
        )
        # Pre-seed all agent statuses as dormant
        for agent in ("Triage", "Forensics", "Containment",
                      "Communications", "Root-Cause Analyst"):
            conn.execute(
                """INSERT OR IGNORE INTO agent_statuses
                   (incident_id, agent, state, updated_at) VALUES (?, ?, 'dormant', ?)""",
                (incident_id, agent, now),
            )


def set_incident_room(incident_id: str, room_id: str) -> None:
    _update_incident(incident_id, room_id=room_id)


def set_incident_state(incident_id: str, state: str) -> None:
    _update_incident(incident_id, state=state)


def get_incident(incident_id: str) -> Optional[dict]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
    return dict(row) if row else None


def get_incident_by_room(room_id: str) -> Optional[dict]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE room_id = ?", (room_id,)
        ).fetchone()
    return dict(row) if row else None


def list_incidents() -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM incidents ORDER BY created_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def _update_incident(incident_id: str, **kwargs) -> None:
    kwargs["updated_at"] = _now()
    sets = ", ".join(f"{k} = ?" for k in kwargs)
    vals = list(kwargs.values()) + [incident_id]
    with _connect() as conn:
        conn.execute(
            f"UPDATE incidents SET {sets} WHERE incident_id = ?", vals
        )


# ── Agent status helpers ──────────────────────────────────────────────────

def set_agent_state(incident_id: str, agent: str, state: str) -> None:
    with _connect() as conn:
        conn.execute(
            """INSERT INTO agent_statuses (incident_id, agent, state, updated_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(incident_id, agent) DO UPDATE
               SET state = excluded.state, updated_at = excluded.updated_at""",
            (incident_id, agent, state, _now()),
        )


def get_agent_statuses(incident_id: str) -> dict[str, str]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT agent, state FROM agent_statuses WHERE incident_id = ?",
            (incident_id,),
        ).fetchall()
    return {r["agent"]: r["state"] for r in rows}


def get_agent_statuses_detailed(incident_id: str) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT agent, state, updated_at FROM agent_statuses WHERE incident_id = ?",
            (incident_id,),
        ).fetchall()
    return [dict(r) for r in rows]



# ── Message feed helpers ──────────────────────────────────────────

def append_message(incident_id: str, author: str, content: str) -> None:
    with _connect() as conn:
        conn.execute(
            """INSERT INTO room_messages (incident_id, author, content, posted_at)
               VALUES (?, ?, ?, ?)""",
            (incident_id, author, content, _now()),
        )


def get_messages(incident_id: str, since_id: int = 0) -> list[dict]:
    with _connect() as conn:
        rows = conn.execute(
            """SELECT id, author, content, posted_at FROM room_messages
               WHERE incident_id = ? AND id > ?
               ORDER BY id ASC""",
            (incident_id, since_id),
        ).fetchall()
    return [dict(r) for r in rows]


# ── Utility ───────────────────────────────────────────────────────

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def abandon_stale_incidents() -> int:
    """
    Mark any non-closed/non-abandoned incidents as `abandoned`.
    Called at orchestrator startup to clean up old active test sessions.
    """
    with _connect() as conn:
        stale = conn.execute(
            "SELECT incident_id FROM incidents WHERE state NOT IN ('closed', 'abandoned')"
        ).fetchall()
        stale_ids = [row["incident_id"] for row in stale]
        if stale_ids:
            conn.executemany(
                "UPDATE incidents SET state = 'abandoned', updated_at = ? WHERE incident_id = ?",
                [(_now(), iid) for iid in stale_ids],
            )
    return len(stale_ids)


def count_closed_incidents() -> int:
    """Count the total number of closed incidents."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT COUNT(*) as count FROM incidents WHERE state = 'closed'"
        ).fetchone()
    return row["count"] if row else 0


