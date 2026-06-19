"""
Concord — Audit Logger

Writes JSON-Lines to logs/incidents.jsonl independently of the Band Room,
satisfying the NFR for independent observability.
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

LOG_PATH = os.getenv("CONCORD_LOG_PATH", "logs/incidents.jsonl")
_std_logger = logging.getLogger("concord.logger")


def _ensure_log_dir() -> None:
    Path(LOG_PATH).parent.mkdir(parents=True, exist_ok=True)


def log_event(
    incident_id: str,
    agent: str,
    action: str,
    content_summary: str = "",
    extra: dict | None = None,
) -> None:
    """Append one audit event to the JSONL log."""
    _ensure_log_dir()
    record = {
        "incident_id": incident_id,
        "agent": agent,
        "action": action,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "content_summary": content_summary[:200] if content_summary else "",
    }
    if extra:
        record.update(extra)

    try:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
    except OSError as exc:
        _std_logger.warning("Failed to write audit log: %s", exc)


def log_alert_received(incident_id: str, alert: dict) -> None:
    log_event(incident_id, "Orchestrator", "alert_received",
              content_summary=alert.get("description", "")[:200])


def log_room_created(incident_id: str, room_id: str) -> None:
    log_event(incident_id, "Orchestrator", "room_created",
              extra={"room_id": room_id})


def log_agent_posted(incident_id: str, agent: str, post_type: str) -> None:
    log_event(incident_id, agent, "posted", content_summary=post_type)


def log_approval(incident_id: str, decision: str) -> None:
    log_event(incident_id, "HumanAnalyst", "approval",
              content_summary=decision)


def log_incident_closed(incident_id: str) -> None:
    log_event(incident_id, "Orchestrator", "incident_closed")
