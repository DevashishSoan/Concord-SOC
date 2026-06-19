"""
Concord — Shared Agent Configuration & Orchestrator Reporter

Every agent imports this module to:
  1. Load Band credentials from agent_config.yaml
  2. Report its status to the orchestrator (so the dashboard stays live)
  3. Record its post content in the shared message feed
"""
from __future__ import annotations

import asyncio
import dataclasses
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import yaml
from dotenv import load_dotenv

load_dotenv()

log = logging.getLogger("concord.shared.config")

ORCHESTRATOR_URL = f"http://127.0.0.1:{os.getenv('ORCHESTRATOR_PORT', '8000')}"
BAND_REST_URL = os.getenv("BAND_REST_URL", "https://app.band.ai")
BAND_WS_URL = os.getenv("BAND_WS_URL", "wss://app.band.ai/api/v1/socket/websocket")

# ---------------------------------------------------------------------------
# Stale-backlog guard — since_message_id equivalent
#
# The Band SDK does NOT expose a since_message_id / after_id / last_seen_id
# parameter on its /next message-polling endpoint; delivery state is tracked
# server-side per agent×room.  We implement the "only process messages from
# the point the agent joins a room" guarantee at the application layer:
# any Band message whose creation timestamp predates the incident's DB
# registration time (minus this buffer) is treated as pre-join backlog and
# dropped without processing.
#
# The buffer absorbs clock skew between our SQLite writer and the Band
# platform's message timestamper.  Override via env var if needed.
# ---------------------------------------------------------------------------
SINCE_MSG_BACKLOG_BUFFER_SECS: float = float(
    os.getenv("SINCE_MSG_BACKLOG_BUFFER_SECS", "60")
)


def is_mock_mode() -> bool:
    """Check if the system is running in mock mode."""
    if os.getenv("MOCK_BAND", "false").lower() == "true":
        return True
    
    band_api_key = os.getenv("BAND_API_KEY", "")
    if not band_api_key or "YOUR-" in band_api_key or band_api_key.lower() == "placeholder" or band_api_key.startswith("test_"):
        return True

    try:
        for path in ("agent_config.yaml", "../agent_config.yaml"):
            p = Path(path)
            if p.exists():
                cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
                for agent_key in ("triage", "forensics", "containment", "communications", "rootcause"):
                    agent = cfg.get(agent_key, {})
                    agent_id = agent.get("agent_id", "")
                    api_key = agent.get("api_key", "")
                    if (
                        not agent_id
                        or not api_key
                        or "YOUR-" in str(agent_id)
                        or "YOUR-" in str(api_key)
                        or str(api_key).lower() == "placeholder"
                        or str(api_key).startswith("test_")
                    ):
                        return True
                return False
    except Exception:
        return True
    return True



def load_agent_config(agent_key: str) -> tuple[str, str, str]:
    """
    Load (agent_id, api_key, agent_name) from agent_config.yaml.
    Searches current dir and one level up.
    """
    for path in ("agent_config.yaml", "../agent_config.yaml"):
        p = Path(path)
        if p.exists():
            cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
            entry = cfg[agent_key]
            return entry["agent_id"], entry["api_key"], entry["agent_name"]
    raise FileNotFoundError(
        "agent_config.yaml not found. Copy the .template and fill in credentials."
    )


def get_all_agent_names() -> dict[str, str]:
    """Return {key: agent_name} for all five specialists."""
    for path in ("agent_config.yaml", "../agent_config.yaml"):
        p = Path(path)
        if p.exists():
            cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
            return {k: v["agent_name"] for k, v in cfg.items()}
    return {}


def create_adapter(model: str, system_prompt: str, max_tokens: int) -> Any:
    """Dynamically create either a GroqAdapter or AnthropicAdapter based on environment variables."""
    if os.getenv("GROQ_API_KEY"):
        from agents.shared.groq_adapter import GroqAdapter
        return GroqAdapter(
            model=model,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
        )
    else:
        from band.adapters import AnthropicAdapter
        return AnthropicAdapter(
            model=model,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
        )



async def report_status(incident_id: str, agent: str, status: str) -> None:
    """Fire-and-forget POST to the orchestrator's status endpoint."""
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(
                f"{ORCHESTRATOR_URL}/api/agent-status",
                json={"incident_id": incident_id, "agent": agent, "status": status},
            )
    except Exception as exc:  # noqa: BLE001
        log.debug("Could not report status to orchestrator: %s", exc)


async def record_message(incident_id: str, author: str, content: str) -> None:
    """Send message content to orchestrator for the dashboard feed."""
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.post(
                f"{ORCHESTRATOR_URL}/api/message",
                json={"incident_id": incident_id, "author": author, "content": content},
            )
    except Exception as exc:  # noqa: BLE001
        log.debug("Could not record message to orchestrator: %s", exc)


def wrap_agent(agent: Any, agent_key: str, api_key: str) -> Any:
    """
    Wrap agent events and tool calls for automated status updates and message recording.
    """
    original_adapter = agent._adapter
    names = get_all_agent_names()
    agent_name = names.get(agent_key, agent.agent_name or agent_key.capitalize())
    original_on_event = original_adapter.on_event

    async def wrapped_on_event(inp: Any) -> None:
        # Give the Band server a short window to index the newly posted message
        # before the SDK preprocessor syncs history via the REST API.
        await asyncio.sleep(3)

        from orchestrator import state
        from orchestrator import room_manager

        # 1. Lookup incident_id from room_id
        incident = state.get_incident_by_room(inp.room_id)
        if not incident:
            # Ignore events for rooms not registered in the SQLite database (e.g. stale/old rooms from previous sessions)
            log.info("[%s] Ignoring event for unregistered room: %s (likely stale/old room)", agent_name, inp.room_id)
            return

        # Ignore events for closed or abandoned incidents
        if incident.get("state") in ("closed", "abandoned"):
            log.debug("[%s] Ignoring event for closed/abandoned incident: %s in room %s", agent_name, incident["incident_id"], inp.room_id)
            return

        # ── Pre-join backlog guard (since_message_id equivalent) ────────────
        # Drop any message that predates this incident's DB registration.
        # This fires when an agent reconnects to Band after a restart and its
        # /next delivery queue replays messages from the current room that
        # were posted before the agent's current session began.
        # (The Band SDK provides no after_id / since_message_id on /next.)
        _msg_ts = getattr(inp.msg, "created_at", None)
        if _msg_ts is not None:
            _raw_inc_ts = incident.get("created_at", "")
            if _raw_inc_ts:
                try:
                    _inc_ts = datetime.fromisoformat(_raw_inc_ts)
                    if _inc_ts.tzinfo is None:
                        _inc_ts = _inc_ts.replace(tzinfo=timezone.utc)
                    if _msg_ts.tzinfo is None:
                        _msg_ts = _msg_ts.replace(tzinfo=timezone.utc)
                    _cutoff = _inc_ts - timedelta(seconds=SINCE_MSG_BACKLOG_BUFFER_SECS)
                    if _msg_ts < _cutoff:
                        log.info(
                            "[%s] Dropping pre-join backlog message in room %s "
                            "(msg_time=%s < incident_cutoff=%s). "
                            "Adjust SINCE_MSG_BACKLOG_BUFFER_SECS if needed.",
                            agent_name, inp.room_id,
                            _msg_ts.isoformat(), _cutoff.isoformat(),
                        )
                        return
                except Exception as _ts_exc:
                    log.debug(
                        "[%s] Skipping timestamp backlog-check for room %s: %s",
                        agent_name, inp.room_id, _ts_exc,
                    )
        # ────────────────────────────────────────────────────────────────────

        incident_id = incident["incident_id"]

        # 2. Record incoming human message if not already recorded
        if inp.msg.sender_name == "Human Analyst" or inp.msg.sender_type == "User":
            # Check if it already exists in the DB
            with state._connect() as conn:
                exists = conn.execute(
                    "SELECT 1 FROM room_messages WHERE incident_id = ? AND author = ? AND content = ?",
                    (incident_id, "Human Analyst", inp.msg.content)
                ).fetchone()
            if not exists:
                state.append_message(incident_id, "Human Analyst", inp.msg.content)

        # 3. Update agent status to active
        state.set_agent_state(incident_id, agent_name, "active")

        # 4. Wrap tools to intercept outgoing messages
        class ConcordWrappedTools:
            def __init__(self, original_tools):
                self.original_tools = original_tools

            def __getattr__(self, name):
                return getattr(self.original_tools, name)

            async def execute_tool_call(self, tool_name: str, tool_input: dict) -> Any:
                if tool_name == "band_send_message":
                    content = tool_input.get("content", "")
                    # Record the outgoing message
                    state.append_message(incident_id, agent_name, content)

                    # If this is Triage posting a Critical severity, trigger simulated escalation!
                    if agent_key == "triage" and "Severity: Critical" in content:
                        async def simulate_escalation():
                            await asyncio.sleep(2)
                            esc_msg = "🚨 ESCALATION NOTICE: Incident severity is CRITICAL. Escalating to Duty Manager (@SecurityManager) for priority sign-off."
                            try:
                                # Use a valid mention (Forensics) for the broadcast escalation message
                                import yaml
                                cfg_path = next(
                                    (p for p in ("agent_config.yaml", "../agent_config.yaml") if Path(p).exists()),
                                    None
                                )
                                escalation_mentions = []
                                if cfg_path:
                                    cfg = yaml.safe_load(Path(cfg_path).read_text(encoding="utf-8"))
                                    forensics_name = cfg.get("forensics", {}).get("agent_name", "Forensics")
                                    escalation_mentions = [forensics_name]
                                await room_manager.post_message(
                                    room_id=inp.room_id,
                                    content=esc_msg,
                                    mentions=escalation_mentions,
                                    api_key=api_key,
                                )
                                state.append_message(incident_id, "Orchestrator", esc_msg)
                            except Exception as e:
                                log.error("Escalation post failed: %s", e)

                            await asyncio.sleep(3)
                            ack_msg = "👤 @SecurityManager: Escalation received and verified. Proceeding with containment."
                            try:
                                await room_manager.post_message(
                                    room_id=inp.room_id,
                                    content=ack_msg,
                                    mentions=escalation_mentions if escalation_mentions else ["Forensics"],
                                    api_key=api_key,
                                )
                                state.append_message(incident_id, "Security Manager", ack_msg)
                            except Exception as e:
                                log.error("Escalation confirmation failed: %s", e)

                        # Run in background
                        asyncio.create_task(simulate_escalation())

                return await self.original_tools.execute_tool_call(tool_name, tool_input)

        wrapped_tools = ConcordWrappedTools(inp.tools)
        # AgentInput is a frozen dataclass — use dataclasses.replace() to create
        # a new instance with the wrapped tools instead of mutating in place.
        inp = dataclasses.replace(inp, tools=wrapped_tools)

        # 5. Execute original agent logic
        try:
            await original_on_event(inp)

            # 6. Determine final agent status
            with state._connect() as conn:
                last_msg = conn.execute(
                    "SELECT content FROM room_messages WHERE incident_id = ? AND author = ? ORDER BY id DESC LIMIT 1",
                    (incident_id, agent_name)
                ).fetchone()

            if not last_msg or "GATE STATUS: Waiting" in last_msg["content"]:
                state.set_agent_state(incident_id, agent_name, "dormant")
            else:
                state.set_agent_state(incident_id, agent_name, "complete")
        except Exception as exc:
            state.set_agent_state(incident_id, agent_name, "error")
            raise exc

    original_adapter.on_event = wrapped_on_event
    return agent

