"""
Concord — Room Manager

Handles Band room creation and participant management using the
Triage agent's API key (sibling agents don't require contact requests).
All operations include retry logic with exponential backoff.
"""
from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Optional

import httpx
import yaml

logger = logging.getLogger("concord.room_manager")

BAND_REST_URL = os.getenv("BAND_REST_URL", "https://app.band.ai")
MAX_RETRIES = 4
BACKOFF_BASE = 1.0  # seconds


def _load_all_agents() -> dict:
    """Return {agent_name: {id, handle, name}} from agent_config.yaml."""
    for path in ("agent_config.yaml", "../agent_config.yaml"):
        p = Path(path)
        if p.exists():
            cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
            result = {}
            for key, entry in cfg.items():
                agent_name = entry.get("agent_name", key)
                result[agent_name] = {
                    "id": entry.get("agent_id", ""),
                    "handle": agent_name,
                    "name": agent_name,
                }
            return result
    return {}


def _headers(api_key: str) -> dict:
    return {"X-API-Key": api_key, "Content-Type": "application/json"}


async def _request_with_retry(
    method: str,
    url: str,
    api_key: str,
    **kwargs,
) -> dict:
    """HTTP request with exponential backoff on transient failures."""
    for attempt in range(MAX_RETRIES):
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.request(
                    method, url, headers=_headers(api_key), **kwargs
                )
            if response.status_code in (429, 502, 503, 504):
                wait = BACKOFF_BASE * (2 ** attempt)
                logger.warning("Transient %d — retrying in %.1fs", response.status_code, wait)
                await asyncio.sleep(wait)
                continue
            response.raise_for_status()
            return response.json() if response.content else {}
        except (httpx.NetworkError, httpx.TimeoutException) as exc:
            wait = BACKOFF_BASE * (2 ** attempt)
            logger.warning("Network error (%s) — retrying in %.1fs", exc, wait)
            await asyncio.sleep(wait)
    raise RuntimeError(f"All {MAX_RETRIES} retries exhausted for {method} {url}")


async def find_existing_room(incident_id: str, api_key: str) -> Optional[str]:
    """Return room_id if a room with this incident_id already exists in its title."""
    try:
        data = await _request_with_retry(
            "GET",
            f"{BAND_REST_URL}/api/v1/agent/chats",
            api_key,
        )
        chats = data.get("data", [])
        for chat in chats:
            title = chat.get("title") or ""
            if incident_id in title:
                return chat["id"]
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not check existing rooms: %s", exc)
    return None


async def create_room(incident_id: str, api_key: str) -> str:
    """
    Create (or retrieve existing) Band room for the incident.
    Returns the room_id.
    """
    # Idempotence: return existing room if it already exists
    existing = await find_existing_room(incident_id, api_key)
    if existing:
        logger.info("Room already exists for incident %s → %s", incident_id, existing)
        return existing

    try:
        data = await _request_with_retry(
            "POST",
            f"{BAND_REST_URL}/api/v1/agent/chats",
            api_key,
            json={"chat": {}},
        )
        room_id = data["data"]["id"]
        logger.info("Created room for incident %s → %s", incident_id, room_id)
        return room_id
    except Exception as exc:
        logger.warning("Failed to create new room: %s. Attempting to reuse an existing room...", exc)
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                r = await client.get(
                    f"{BAND_REST_URL}/api/v1/agent/chats?page=1&page_size=100",
                    headers={"X-API-Key": api_key}
                )
                if r.status_code == 200:
                    chats = r.json().get("data", [])
                    if chats:
                        # Pick the oldest room (last in the list) to reuse
                        room_id = chats[-1]["id"]
                        logger.info("Reusing existing room %s for incident %s", room_id, incident_id)
                        return room_id
        except Exception as reuse_exc:
            logger.error("Failed to find existing room to reuse: %s", reuse_exc)
        raise exc


async def add_participant(room_id: str, agent_id: str, api_key: str) -> None:
    """Add a participant by its agent_id to the room (no contact required for siblings)."""
    try:
        await _request_with_retry(
            "POST",
            f"{BAND_REST_URL}/api/v1/agent/chats/{room_id}/participants",
            api_key,
            json={"participant": {"participant_id": agent_id}},
        )
        logger.info("Added agent %s to room %s", agent_id, room_id)
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed to add agent %s: %s", agent_id, exc)


async def post_message(room_id: str, content: str, mentions: list[str], api_key: str) -> dict:
    """
    Post a message into the room @mentioning specific participants.

    Band API requires:
      POST /api/v1/agent/chats/{room_id}/messages
      Body: {"message": {"content": "...", "mentions": [{"id": "uuid", "handle": "Name", "name": "Name"}]}}

    The `mentions` parameter accepts a list of agent name strings; this function
    resolves them to the required {id, handle, name} objects automatically.
    Pass an empty list [] for system/broadcast messages with no specific recipient.
    """
    all_agents = _load_all_agents()
    mention_objects = []
    for name in mentions:
        agent_info = all_agents.get(name)
        if agent_info:
            mention_objects.append({
                "id": agent_info["id"],
                "handle": agent_info["handle"],
                "name": agent_info["name"],
            })
        else:
            logger.warning("Could not resolve mention for '%s' — skipping", name)

    return await _request_with_retry(
        "POST",
        f"{BAND_REST_URL}/api/v1/agent/chats/{room_id}/messages",
        api_key,
        json={"message": {"content": content, "mentions": mention_objects}},
    )


async def get_room_messages(room_id: str, api_key: str) -> list[dict]:
    """Retrieve all messages visible to this agent's context."""
    try:
        data = await _request_with_retry(
            "GET",
            f"{BAND_REST_URL}/api/v1/agent/chats/{room_id}/context",
            api_key,
        )
        return data.get("data", [])
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not fetch messages: %s", exc)
        return []
