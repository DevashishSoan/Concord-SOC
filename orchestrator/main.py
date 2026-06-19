"""
Concord — Orchestrator (FastAPI)

Responsibilities:
  • Receive security alerts via POST /alert
  • Create the Band room (idempotent) and add all five agents
  • Trigger the Triage agent's internal HTTP endpoint to start the chain
  • Serve the live dashboard and its data API
  • Expose agent status/message feed endpoints

FR-1  — Room created within 30s of alert
FR-8  — Live message feed polled every ~3s
FR-9  — Per-agent status (dormant/active/complete)
NFR   — Idempotence, retry logic, independent audit log
"""
# MOCK MODE SWITCHING LOCATIONS:
# - agents/shared/config.py line 31: is_mock_mode() checks MOCK_BAND env var or placeholders/empty credentials in agent_config.yaml.
# - orchestrator/main.py line 40: imports is_mock_mode() from agents.shared.config.
# - orchestrator/main.py line 163: if is_mock_mode() routes alert intake to simulation.simulate_mock_incident.
# - orchestrator/main.py line 326: if is_mock_mode() routes human action to simulation.handle_mock_action.
# - All 5 specialist agents (triage_agent.py line 126, forensics_agent.py line 87, containment_agent.py line 88, communications_agent.py line 144, rootcause_agent.py line 121): check is_mock_mode() at startup to stand by in mock mode.
# - tests/test_edge_cases.py line 146: checks os.getenv("MOCK_BAND") to skip rate limit tests.

from __future__ import annotations

import hashlib
import json
import logging
import os
import asyncio
import sys
from pathlib import Path

# Add project root to sys.path to resolve agents modules cleanly
sys.path.insert(0, str(Path(__file__).parent.parent))
from agents.shared.config import is_mock_mode

import httpx
import yaml
from dotenv import load_dotenv
load_dotenv()
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from orchestrator import logger as audit
from orchestrator import room_manager, state

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("concord.orchestrator")

# ── Load agent config ────────────────────────────────────────────────────────

def _load_cfg() -> dict:
    # Use paths relative to this file so Vercel's CWD doesn't matter
    _here = Path(__file__).parent
    for p in (_here / "../agent_config.yaml", _here / "agent_config.yaml", Path("agent_config.yaml"), Path("../agent_config.yaml")):
        if p.exists():
            return yaml.safe_load(p.read_text(encoding="utf-8"))
    raise FileNotFoundError("agent_config.yaml not found. Copy agent_config.yaml.template and fill in credentials.")

CFG = _load_cfg()

# ── FastAPI app ──────────────────────────────────────────────────────────────

app = FastAPI(title="Concord Orchestrator", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve the dashboard static files
_dashboard_dir = Path(__file__).parent.parent / "dashboard"
try:
    if _dashboard_dir.exists():
        app.mount("/static", StaticFiles(directory=str(_dashboard_dir)), name="static")
except Exception as _static_err:
    log.warning("Could not mount static files: %s", _static_err)


@app.on_event("startup")
async def startup() -> None:
    state.init_db()
    abandoned = state.abandon_stale_incidents()
    if abandoned:
        log.info("Startup cleanup: %d stale open incident(s) marked as abandoned.", abandoned)
    
    # Task 3.2: Validate agent handles at startup (raising exception if invalid in real mode)
    validate_agent_handles(CFG)
    
    log.info("Concord Orchestrator started — DB initialised at %s", os.getenv("CONCORD_DB_PATH", "concord.db"))


# ── Pydantic models ──────────────────────────────────────────────────────────

class AlertPayload(BaseModel):
    source: str
    description: str
    affected_system: str
    timestamp: str
    incident_id: str | None = None  # Optional override; auto-generated if absent


class AgentStatusUpdate(BaseModel):
    incident_id: str
    agent: str
    status: str  # dormant | active | complete | error


class MessageRecord(BaseModel):
    incident_id: str
    author: str
    content: str


class DemoActionPayload(BaseModel):
    incident_id: str
    action: str  # approve | revise
    feedback: str | None = None


class HumanActionPayload(BaseModel):
    decision: str  # APPROVE | REVISE
    note: str | None = None


# ── Alert intake ─────────────────────────────────────────────────────────────

def validate_agent_handles(config: dict) -> None:
    """Confirm all @mention handles match registered Band agent names."""
    if is_mock_mode():
        return
    required = [
        config.get("forensics", {}).get("agent_name"),
        config.get("containment", {}).get("agent_name"),
        config.get("communications", {}).get("agent_name"),
        config.get("rootcause", {}).get("agent_name"),
    ]
    for handle in required:
        if not handle or handle.startswith("YOUR-") or "placeholder" in str(handle).lower():
            raise ValueError(
                f"Agent handle '{handle}' is not configured. "
                f"Set it in agent_config.yaml before deployment."
            )


@app.post("/alert", status_code=202)
async def receive_alert(payload: AlertPayload):
    """
    FR-1 — Accept a security alert and spin up the incident room.
    Idempotent: re-submitting the same alert does NOT create a second room.
    """
    # Deterministic incident_id from (source, timestamp) if not provided
    if payload.incident_id:
        incident_id = payload.incident_id
    else:
        # Hashing source, affected system, and description to ensure strict alert idempotence
        clean_desc = "".join(payload.description.split())
        raw = f"{payload.source}:{payload.affected_system}:{clean_desc}"
        incident_id = "INC-" + hashlib.sha1(raw.encode()).hexdigest()[:8].upper()

    alert_dict = payload.model_dump()

    # Check idempotence
    existing = state.get_incident(incident_id)
    if existing and existing.get("room_id"):
        log.info("Incident %s already has room %s — skipping", incident_id, existing["room_id"])
        return {"incident_id": incident_id, "room_id": existing["room_id"], "status": "already_open"}

    # Create incident record
    state.create_incident(incident_id, alert_dict)
    audit.log_alert_received(incident_id, alert_dict)

    if is_mock_mode():
        # Offline Mock Mode
        log.info("Running in Mock Mode — starting simulation for incident %s", incident_id)
        room_id = f"MOCK-ROOM-{incident_id[4:]}"
        state.set_incident_room(incident_id, room_id)
        audit.log_room_created(incident_id, room_id)

        # Detect scenario
        desc = payload.description.lower()
        if "ransomware" in desc or "locked" in desc:
            scenario = "ransomware"
        elif "exfiltration" in desc or "mega.nz" in desc:
            scenario = "data_exfiltration"
        else:
            scenario = "sql_injection"

        from orchestrator import simulation
        asyncio.create_task(simulation.simulate_mock_incident(incident_id, scenario))
        return {"incident_id": incident_id, "room_id": room_id, "status": "open"}

    # Real Band Mode
    triage_api_key = CFG["triage"]["api_key"]
    agent_ids = [
        CFG["forensics"]["agent_id"],
        CFG["containment"]["agent_id"],
        CFG["communications"]["agent_id"],
        CFG["rootcause"]["agent_id"],
    ]

    # Create Band room using Triage's agent key
    room_id = await room_manager.create_room(incident_id, triage_api_key)
    state.set_incident_room(incident_id, room_id)
    audit.log_room_created(incident_id, room_id)

    # Add other four agents as participants in parallel
    await asyncio.gather(
        *(room_manager.add_participant(room_id, agent_id, triage_api_key) for agent_id in agent_ids)
    )


    # Forward alert to Triage agent's internal HTTP endpoint
    triage_port = int(os.getenv("TRIAGE_INTERNAL_PORT", "8101"))
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            await client.post(
                f"http://127.0.0.1:{triage_port}/process-alert",
                json={
                    "incident_id": incident_id,
                    "room_id": room_id,
                    "alert": alert_dict,
                },
            )
    except Exception as exc:  # noqa: BLE001
        log.error("Could not reach Triage agent: %s. Ensure triage_agent.py is running.", exc)

    state.set_agent_state(incident_id, "Triage", "active")
    return {"incident_id": incident_id, "room_id": room_id, "status": "open"}


# ── Agent state API (called by agents to self-report) ────────────────────────

@app.post("/api/agent-status")
async def update_agent_status(update: AgentStatusUpdate):
    """Agents call this when they start or finish a step."""
    state.set_agent_state(update.incident_id, update.agent, update.status)
    return {"ok": True}


@app.post("/api/message")
async def record_message(msg: MessageRecord):
    """Agents call this after posting to Band, so the dashboard has a feed."""
    state.append_message(msg.incident_id, msg.author, msg.content)
    return {"ok": True}


# ── Dashboard data API ────────────────────────────────────────────────────────

@app.get("/api/incidents")
async def list_incidents(include_abandoned: bool = False):
    incidents = state.list_incidents()
    if not include_abandoned:
        incidents = [i for i in incidents if i.get("state") != "abandoned"]
    return incidents


@app.get("/api/admin/clear-stale")
async def clear_stale_incidents():
    """
    Dev/demo helper: abandons any open incidents with no messages.
    Called by the dashboard 'Reset Demo' button.
    """
    abandoned = state.abandon_stale_incidents()
    log.info("Admin clear-stale: %d incident(s) abandoned.", abandoned)
    return {"abandoned": abandoned}


@app.get("/api/incident/{incident_id}")
async def get_incident(incident_id: str):
    inc = state.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    inc["alert"] = json.loads(inc.get("alert_json") or "{}")
    return inc


@app.get("/api/incident/{incident_id}/status")
async def get_status(incident_id: str):
    inc = state.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    messages = state.get_messages(incident_id)
    revision_count = sum(1 for m in messages if m["author"] == "Communications" and "REVISION #" in m["content"])
    
    agent_statuses = state.get_agent_statuses(incident_id)
    mapped_agent_statuses = {}
    for k, v in agent_statuses.items():
        k_lower = k.lower()
        if "communications" in k_lower:
            k_lower = "comms"
        elif "root-cause" in k_lower or k_lower == "rca":
            k_lower = "rca"
        mapped_agent_statuses[k_lower] = v

    return {
        "incident": inc,
        "agents": agent_statuses,
        "agent_statuses": mapped_agent_statuses,
        "agent_details": state.get_agent_statuses_detailed(incident_id),
        "revision_count": revision_count,
        "awaiting_approval": inc.get("state") == "pending_approval",
        "phase": inc.get("state")
    }


@app.get("/api/incident/{incident_id}/messages")
async def get_messages(incident_id: str, since: int = 0):
    """Polled by the dashboard every 3s for the live message feed."""
    return state.get_messages(incident_id, since_id=since)


@app.post("/api/demo/trigger", status_code=202)
async def trigger_demo_scenario(payload: dict):
    scenario = payload.get("scenario", "sql_injection")
    import datetime
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()

    if scenario == "sql_injection":
        alert = AlertPayload(
            source="WAF-PROD-01",
            description="Repeated UNION-based SQL injection attempts against /api/customers endpoint. 847 requests in 3 minutes from IP 185.220.101.47. Pattern matches CVE-2023-36411 signature.",
            affected_system="customer-db-prod.fintech.internal",
            timestamp=ts
        )
    elif scenario == "ransomware":
        alert = AlertPayload(
            source="EDR-ENDPOINT-99",
            description="Unusual bulk file encryption detected on workstation USER-PC-12. Ext: .locked. Ransom note file HELP_DECRYPT.txt created. Executable matching footprint of LockBit 3.0 detected in Temp folder.",
            affected_system="user-pc-12.fintech.internal",
            timestamp=ts
        )
    elif scenario == "data_exfiltration":
        alert = AlertPayload(
            source="NET-FLOW-MONITOR",
            description="Anomaly: 42.8 GB of encrypted zip data uploaded to mega.nz in 12 minutes. Port 443 outbound from database server db-replica-02. Pattern indicates unauthorized bulk data exfiltration.",
            affected_system="db-replica-02.fintech.internal",
            timestamp=ts
        )
    else:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {scenario}")

    return await receive_alert(alert)


@app.post("/api/demo/action")
async def process_demo_action(payload: DemoActionPayload):
    """
    Endpoint for human action (APPROVE or REVISE).
    Supports both mock/simulation mode and real Band platform mode.
    """
    if is_mock_mode():
        import asyncio
        from orchestrator import simulation
        asyncio.create_task(
            simulation.handle_mock_action(
                payload.incident_id,
                payload.action,
                payload.feedback
            )
        )
        return {"status": "ok"}

    # Real Band Mode
    # Use the specific agent's API key for posting — the orchestrator key is NOT
    # a room participant, so using it yields a 403. Communications and Root-Cause
    # Analyst are both added to the room at creation time, so their keys work.
    incident = state.get_incident(payload.incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    room_id = incident.get("room_id")
    if not room_id:
        raise HTTPException(status_code=400, detail="Incident does not have a Band room associated with it.")

    if payload.action == "approve":
        content = "@Root-Cause Analyst APPROVE"
        mentions = ["Root-Cause Analyst"]
        # Use Root-Cause Analyst's key — it is a room participant
        posting_key = CFG.get("rootcause", {}).get("api_key") or os.getenv("BAND_API_KEY")
    elif payload.action == "revise":
        feedback = payload.feedback or ""
        content = f"@Communications REVISE: {feedback}"
        mentions = ["Communications"]
        # Use Communications agent's key — it is a room participant
        posting_key = CFG.get("communications", {}).get("api_key") or os.getenv("BAND_API_KEY")
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported action: {payload.action}")

    if not posting_key:
        raise HTTPException(
            status_code=400,
            detail="No agent API key available for posting. Check agent_config.yaml."
        )

    try:
        await room_manager.post_message(
            room_id=room_id,
            content=content,
            mentions=mentions,
            api_key=posting_key
        )
        # Directly append message locally for immediate UI response
        state.append_message(payload.incident_id, "Human Analyst", content)
    except Exception as exc:
        log.error("Failed to post human action message: %s", exc)
        raise HTTPException(status_code=500, detail=f"Failed to post message to Band platform: {exc}")

    return {"status": "ok"}


@app.post("/api/incident/{incident_id}/human-action")
async def process_human_action(incident_id: str, payload: HumanActionPayload):
    action = payload.decision.lower()  # "approve" or "revise"
    feedback = payload.note
    demo_payload = DemoActionPayload(
        incident_id=incident_id,
        action=action,
        feedback=feedback
    )
    return await process_demo_action(demo_payload)


@app.get("/api/incident/{incident_id}/export-audit")
async def export_incident_log_audit(incident_id: str):
    return await export_incident_log(incident_id)


@app.get("/api/incident/{incident_id}/export")
async def export_incident_log(incident_id: str):
    from fastapi.responses import StreamingResponse
    import io

    inc = state.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    messages = state.get_messages(incident_id)
    statuses = state.get_agent_statuses(incident_id)

    log_lines = []
    log_lines.append(json.dumps({
        "event": "incident_metadata",
        "incident_id": incident_id,
        "room_id": inc.get("room_id"),
        "state": inc.get("state"),
        "created_at": inc.get("created_at"),
        "alert": json.loads(inc.get("alert_json") or "{}")
    }))

    log_lines.append(json.dumps({
        "event": "agent_statuses",
        "statuses": statuses
    }))

    for msg in messages:
        log_lines.append(json.dumps({
            "event": "message",
            "author": msg["author"],
            "content": msg["content"],
            "posted_at": msg["posted_at"]
        }))

    content = "\n".join(log_lines) + "\n"
    return StreamingResponse(
        io.BytesIO(content.encode("utf-8")),
        media_type="text/plain",
        headers={"Content-Disposition": f"attachment; filename=incident-{incident_id}-audit-log.jsonl"}
    )


# ── Dashboard page ───────────────────────────────────────────────────────────

@app.get("/")
async def landing():
    p = _dashboard_dir / "landing.html"
    if p.exists():
        return FileResponse(str(p))
    return JSONResponse({"message": "Landing page not found."}, status_code=404)


@app.get("/dashboard")
async def dashboard():
    p = _dashboard_dir / "index.html"
    if p.exists():
        return FileResponse(str(p))
    return JSONResponse({"message": "Dashboard not found. Build dashboard/ files."}, status_code=404)


@app.get("/health")
async def health():
    import orchestrator.state as state
    from agents.shared.config import is_mock_mode
    closed_count = 0
    try:
        closed_count = state.count_closed_incidents()
    except Exception:
        pass
    return {
        "status": "ok",
        "incidents_closed": closed_count,
        "mock_mode": is_mock_mode()
    }

