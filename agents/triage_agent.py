"""
Concord — Triage Agent

Responsibilities:
  • Expose a local HTTP endpoint so the Orchestrator can push alerts
  • Create the Band room, add all other agents as participants
  • Classify the alert (severity, category, summary)
  • Post result and @mention Forensics, Communications, Root-Cause Analyst
  • Report status back to the orchestrator throughout

Runs on:  Anthropic Claude (via band-sdk AnthropicAdapter)
Provider: Anthropic API key (ANTHROPIC_API_KEY env var)
          — must be the product credential, not the development credential.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from threading import Thread

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI
from pydantic import BaseModel
from band import Agent

# ── path setup so we can import shared from any working directory ─────────────
sys.path.insert(0, str(Path(__file__).parent.parent))
from agents.shared.config import (
    BAND_REST_URL, BAND_WS_URL,
    get_all_agent_names, load_agent_config,
    record_message, report_status, create_adapter,
)
from orchestrator import room_manager

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("concord.triage")

# ─────────────────────────────────────────────────────────────────────────────
# System Prompt
# ─────────────────────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """\
You are the Triage specialist for CONCORD, an Autonomous Security Operations Center.

YOUR ROLE:
Analyse incoming security alerts and produce an immediate, factual classification.
You do NOT speculate beyond what the alert explicitly states.

WHEN ACTIVATED:
You will receive a security alert. Produce your classification in EXACTLY this format:

---
🔍 TRIAGE CLASSIFICATION
Severity: [Low | Medium | High | Critical]
Category: [e.g. SQL Injection, Brute Force, Ransomware, Data Exfiltration, Privilege Escalation]
Summary: [2–3 factual sentences describing the observed event. No speculation.]
---

HANDOFF INSTRUCTIONS:
After composing your classification, use the band_send_message tool to post it.
In the `mentions` parameter include ALL of the following agent names (exact spelling):
  - {forensics}
  - {communications}
  - {rootcause}

Addressing Forensics directly for the handoff; CC'ing Communications and the Root-Cause Analyst
so they have the full record from the start.

Example band_send_message call:
  content: "🔍 TRIAGE CLASSIFICATION\\nSeverity: Critical\\n..."
  mentions: ["{forensics}", "{communications}", "{rootcause}"]

Do NOT send any other messages. One structured post, then done.
"""

# ─────────────────────────────────────────────────────────────────────────────
# Internal HTTP API (receives alerts from the orchestrator)
# ─────────────────────────────────────────────────────────────────────────────

internal_app = FastAPI(title="Triage Internal API")

# Shared state across the alert endpoint and the Band agent loop
_pending_alert: dict | None = None
_agent_ref: Agent | None = None


class AlertRequest(BaseModel):
    incident_id: str
    room_id: str
    alert: dict


@internal_app.post("/process-alert")
async def process_alert(req: AlertRequest):
    """
    Called by the Orchestrator after the room has been created.
    Stores the alert for the agent loop to pick up.
    """
    global _pending_alert
    _pending_alert = req.model_dump()
    log.info("Received alert for incident %s in room %s", req.incident_id, req.room_id)
    return {"status": "queued"}


@internal_app.get("/health")
async def health():
    return {"status": "ok", "agent": "Triage"}


# ─────────────────────────────────────────────────────────────────────────────
# Band Agent
# ─────────────────────────────────────────────────────────────────────────────

async def run_triage_agent() -> None:
    from agents.shared.config import is_mock_mode
    if is_mock_mode():
        log.info("[MOCK MODE ACTIVE] Triage Agent standing by.")
        while True:
            await asyncio.sleep(3600)

    agent_id, api_key, agent_name = load_agent_config("triage")
    names = get_all_agent_names()
    forensics_name = names.get("forensics", "Forensics")

    system_prompt = SYSTEM_PROMPT.format(
        forensics=names.get("forensics", "Forensics"),
        communications=names.get("communications", "Communications"),
        rootcause=names.get("rootcause", "Root-Cause Analyst"),
    )

    adapter = create_adapter(
        model=os.getenv("TRIAGE_MODEL", "claude-sonnet-4-5-20250929"),
        system_prompt=system_prompt,
        max_tokens=2048,
    )

    agent = Agent.create(
        adapter=adapter,
        agent_id=agent_id,
        api_key=api_key,
        ws_url=BAND_WS_URL,
        rest_url=BAND_REST_URL,
    )

    # Background task: watch for pending alerts and send them into the room
    async def alert_injector() -> None:
        global _pending_alert
        while True:
            await asyncio.sleep(1)
            if _pending_alert is None:
                continue
            alert_data = _pending_alert
            _pending_alert = None

            incident_id = alert_data["incident_id"]
            room_id = alert_data["room_id"]
            alert = alert_data["alert"]

            await report_status(incident_id, agent_name, "active")

            # Post the alert into the room to kick off the triage workflow.
            # IMPORTANT: Band API prohibits self-mentions.
            # We mention Forensics (required: ≥1 mention) and address Triage in text.
            # Since Triage is monitoring the room via WebSocket, it will receive
            # this message and process it autonomously.
            alert_content = (
                f"[INCIDENT {incident_id}] New security alert requires immediate classification:\n\n"
                f"Source: {alert.get('source')}\n"
                f"Affected System: {alert.get('affected_system')}\n"
                f"Timestamp: {alert.get('timestamp')}\n"
                f"Description: {alert.get('description')}\n\n"
                f"Triage — please produce your TRIAGE CLASSIFICATION now."
            )
            try:
                # Load Forensics' config to get its API key. We post the alert using Forensics' credentials
                # so the sender is "Forensics", which ensures Triage receives the room event and triggers autonomously.
                _, forensics_api_key, _ = load_agent_config("forensics")
                await room_manager.post_message(
                    room_id=room_id,
                    content=alert_content,
                    mentions=[agent_name],  # Mention Triage so it receives the notification and avoids self-mention
                    api_key=forensics_api_key,
                )
                log.info("Alert injected into room %s for incident %s", room_id, incident_id)
                from orchestrator import state
                state.append_message(incident_id, "Orchestrator", alert_content)
            except Exception as exc:  # noqa: BLE001
                log.error("Failed to inject alert: %s", exc)

    asyncio.create_task(alert_injector())

    from agents.shared.config import wrap_agent
    agent = wrap_agent(agent, "triage", api_key)

    log.info("Triage agent running and connected to Band — waiting for alerts.")
    await agent.run()


# ─────────────────────────────────────────────────────────────────────────────
# Entry point — run both servers concurrently
# ─────────────────────────────────────────────────────────────────────────────

async def main() -> None:
    port = int(os.getenv("TRIAGE_INTERNAL_PORT", "8101"))
    config = uvicorn.Config(internal_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)

    await asyncio.gather(
        server.serve(),
        run_triage_agent(),
    )


if __name__ == "__main__":
    asyncio.run(main())
