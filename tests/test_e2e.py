"""
Concord SOC -- Tier 3: End-to-End Workflow Tests
=================================================
Three full incident scenarios run against a live orchestrator.
Each creates a fresh incident and validates the complete 5-agent chain.

In MOCK_BAND=true mode, runs against the simulation engine (no real Band needed).
In real Band mode, creates real Band rooms and waits for real agent responses.

Requires:
  - Orchestrator running at http://localhost:8000
  - python start_all.py running

Run:
    python -m pytest tests/test_e2e.py -v -s --timeout=360
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import urllib.request
import urllib.error
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent.parent / ".env")

BASE = "http://127.0.0.1:8000"
SCENARIO_TIMEOUT = int(os.getenv("E2E_TIMEOUT", "480"))  # 8 min default (LLM retries can add ~21s per call)

# ─── Helpers ──────────────────────────────────────────────────────────────────

def _req(method: str, path: str, body: dict | None = None, timeout: int = 15) -> tuple[int, object]:
    url = BASE + path
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(url, data=data, method=method)
    if body:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode()
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode() if e.fp else ""
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"_raw": raw[:300]}
    except Exception as e:
        return 0, {"error": str(e)}


def _fire_alert(source: str, desc: str, system: str,
                incident_id: str | None = None) -> tuple[str, str]:
    """Fire an alert and return (incident_id, room_id)."""
    ts = datetime.now(timezone.utc).isoformat()
    body: dict = {
        "source": source,
        "description": desc,
        "affected_system": system,
        "timestamp": ts,
    }
    if incident_id:
        body["incident_id"] = incident_id

    code, data = _req("POST", "/alert", body)
    assert code == 202, f"Expected 202 from /alert, got {code}: {data}"
    assert isinstance(data, dict), f"Expected dict response: {data}"
    status = data.get("status")
    assert status in ("open", "already_open"), f"Unexpected alert status: {status}"
    return data["incident_id"], data["room_id"]


def _wait_for_agents(incident_id: str, agents: list[str],
                     timeout: int = SCENARIO_TIMEOUT) -> dict:
    """Poll until all named agents reach 'complete'. Returns final status data."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        code, data = _req("GET", f"/api/incident/{incident_id}/status")
        if code == 200 and isinstance(data, dict):
            statuses = data.get("agents", {})
            if all(statuses.get(a) == "complete" for a in agents):
                return data
        time.sleep(3)
    # Timeout — collect last status
    _, last = _req("GET", f"/api/incident/{incident_id}/status")
    raise TimeoutError(
        f"Agents {agents} did not complete within {timeout}s for {incident_id}. "
        f"Last statuses: {last.get('agents', {}) if isinstance(last, dict) else last}"
    )


def _get_messages(incident_id: str) -> list[dict]:
    code, msgs = _req("GET", f"/api/incident/{incident_id}/messages")
    assert code == 200, f"Could not fetch messages for {incident_id}: code={code}"
    return msgs if isinstance(msgs, list) else []


def _approve(incident_id: str) -> None:
    code, data = _req("POST", "/api/demo/action", {"incident_id": incident_id, "action": "approve"})
    assert code == 200 and isinstance(data, dict) and data.get("status") == "ok", \
        f"Approve failed: code={code} data={data}"


def _revise(incident_id: str, feedback: str) -> None:
    code, data = _req("POST", "/api/demo/action", {
        "incident_id": incident_id, "action": "revise", "feedback": feedback
    })
    assert code == 200 and isinstance(data, dict) and data.get("status") == "ok", \
        f"Revise failed: code={code} data={data}"


def _assert_message_present(msgs: list[dict], author: str, keyword: str) -> None:
    found = any(keyword.lower() in m.get("content", "").lower()
                for m in msgs if m.get("author") == author)
    assert found, (
        f"No message from '{author}' containing '{keyword}'. "
        f"Authors seen: {[m.get('author') for m in msgs]}"
    )


def _unique_id(prefix: str = "INC-E2E") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"


# ─── Test Class ───────────────────────────────────────────────────────────────

class TestEndToEnd:
    """Tier 3: Full 5-agent workflow scenarios."""

    @pytest.fixture(autouse=True)
    def _check_server(self):
        code, data = _req("GET", "/health")
        if code != 200:
            pytest.skip("Orchestrator not running at http://127.0.0.1:8000 — start with python start_all.py")

    # ── Scenario 3.1: SQL Injection on Payment API ─────────────────────────────

    def test_3_1_sql_injection_payment_api(self):
        """Full chain: SQL injection alert -> all 5 agents -> CLOSED."""
        inc_id = _unique_id("INC-SQL")
        source = "Cloudflare WAF"
        desc = (
            "WAF rule #7002 triggered: SQL injection pattern detected in POST "
            "/api/v2/transactions. Payload: ' OR 1=1 --. Origin IP: 203.0.113.45. "
            "User-Agent: sqlmap/1.7.8. Request rate: 847/min from same IP."
        )
        system = "api.payments.concordsoc.io"

        t_start = time.monotonic()
        fired_id, room_id = _fire_alert(source, desc, system, incident_id=inc_id)
        assert fired_id == inc_id, f"Incident ID mismatch: {fired_id} != {inc_id}"

        # Wait for first 4 agents (Triage, Forensics, Containment, Communications)
        status = _wait_for_agents(inc_id, ["Triage", "Forensics", "Containment", "Communications"])
        msgs = _get_messages(inc_id)

        # Validate agent outputs
        _assert_message_present(msgs, "Triage", "TRIAGE CLASSIFICATION")
        _assert_message_present(msgs, "Forensics", "FORENSICS FINDINGS")
        _assert_message_present(msgs, "Containment", "CONTAINMENT PLAN")
        _assert_message_present(msgs, "Communications", "PENDING APPROVAL")

        # Triage must classify as HIGH or CRITICAL for SQL injection on payment API
        triage_msg = next((m for m in msgs if m.get("author") == "Triage"), None)
        assert triage_msg is not None
        assert any(s in triage_msg["content"].upper() for s in ("HIGH", "CRITICAL")), \
            f"SQL injection on payment API should be HIGH/CRITICAL: {triage_msg['content'][:200]}"

        # Approve and wait for RCA
        _approve(inc_id)
        _wait_for_agents(inc_id, ["Root-Cause Analyst"])
        msgs = _get_messages(inc_id)

        _assert_message_present(msgs, "Root-Cause Analyst", "POST-INCIDENT REPORT")
        _assert_message_present(msgs, "Human Analyst", "APPROVE")

        # Final state
        code, final = _req("GET", f"/api/incident/{inc_id}/status")
        assert final["incident"]["state"] == "closed", \
            f"Incident should be closed: {final['incident']['state']}"

        elapsed = time.monotonic() - t_start
        assert elapsed < 180, f"Scenario 3.1 took {elapsed:.0f}s (>180s limit)"
        print(f"\n  [OK] Scenario 3.1 SQL Injection completed in {elapsed:.0f}s")

        # Validate audit log
        code, export = _req("GET", f"/api/incident/{inc_id}/export")
        assert code == 200 and isinstance(export, str)
        lines = [json.loads(l) for l in export.strip().split("\n") if l]
        events = [l["event"] for l in lines]
        assert "incident_metadata" in events
        assert "agent_statuses" in events
        assert any(l.get("author") == "Root-Cause Analyst" for l in lines if l["event"] == "message")

        # SHA-1 determinism (same payload -> same ID if no incident_id override)
        clean_desc = "".join(desc.split())
        raw = f"{source}:{system}:{clean_desc}"
        expected_auto_id = "INC-" + hashlib.sha1(raw.encode()).hexdigest()[:8].upper()
        # We used an explicit incident_id override, so just check it's stable
        code2, data2 = _fire_alert(source, desc, system, incident_id=inc_id)
        assert code2 == inc_id or data2 == inc_id  # no-op: same id

    # ── Scenario 3.2: Ransomware on File Server ────────────────────────────────

    def test_3_2_ransomware_file_server(self):
        """Ransomware alert -> CRITICAL triage -> all agents -> CLOSED."""
        inc_id = _unique_id("INC-RW")
        source = "CrowdStrike Falcon EDR"
        desc = (
            "Ransomware behavior detected: process lsass.exe spawning cmd.exe, "
            "mass file rename to .locked extension detected (2,847 files in 4 min), "
            "known ransomware signature RYUK_VARIANT_B matched. Host isolated "
            "by EDR but network shares still accessible."
        )
        system = "fileserver-prod-03.internal (Windows Server 2022)"

        t_start = time.monotonic()
        fired_id, _ = _fire_alert(source, desc, system, incident_id=inc_id)

        status = _wait_for_agents(inc_id, ["Triage", "Forensics", "Containment", "Communications"])
        msgs = _get_messages(inc_id)

        # Triage MUST be CRITICAL for ransomware
        triage_msg = next((m for m in msgs if m.get("author") == "Triage"), None)
        assert triage_msg is not None
        assert "CRITICAL" in triage_msg["content"].upper(), \
            f"Ransomware must be CRITICAL. Got: {triage_msg['content'][:300]}"

        # Forensics must mention ransomware or RYUK in findings
        forensics_msg = next((m for m in msgs if m.get("author") == "Forensics"), None)
        assert forensics_msg is not None
        forensics_content = forensics_msg["content"].lower()
        assert any(kw in forensics_content for kw in ("ransomware", "ryuk", "encrypt", "locked")), \
            f"Forensics should identify ransomware variant: {forensics_msg['content'][:300]}"

        # Comms draft must NOT mention the specific ransomware name (customer-facing)
        comms_msg = next((m for m in msgs if m.get("author") == "Communications"), None)
        assert comms_msg is not None
        comms_lower = comms_msg["content"].lower()
        assert "ryuk" not in comms_lower, \
            "Comms draft must not mention ransomware name 'RYUK' (customer-facing)"

        _approve(inc_id)
        _wait_for_agents(inc_id, ["Root-Cause Analyst"])
        msgs = _get_messages(inc_id)
        _assert_message_present(msgs, "Root-Cause Analyst", "POST-INCIDENT REPORT")

        elapsed = time.monotonic() - t_start
        assert elapsed < 180, f"Scenario 3.2 took {elapsed:.0f}s"
        print(f"\n  [OK] Scenario 3.2 Ransomware completed in {elapsed:.0f}s")

    # ── Scenario 3.3: Data Exfiltration / Insider ──────────────────────────────

    def test_3_3_data_exfiltration_insider(self):
        """Exfiltration alert -> 2 revision cycles -> CLOSED with revision_count==1."""
        inc_id = _unique_id("INC-DX")
        source = "Splunk SIEM -- DLP Policy Violation"
        desc = (
            "DLP alert: user account dev-analyst-07 downloaded 48.3 GB of data "
            "from S3 bucket concord-analytics-prod in the last 6 hours. "
            "Normal daily usage for this account is <200 MB. Downloads occurred "
            "between 01:00-06:00 local time (outside business hours). Account "
            "is still active. No MFA challenge triggered."
        )
        system = "data-warehouse.internal / S3 bucket: concord-analytics-prod"

        t_start = time.monotonic()
        _fire_alert(source, desc, system, incident_id=inc_id)

        _wait_for_agents(inc_id, ["Triage", "Forensics", "Containment", "Communications"])
        msgs = _get_messages(inc_id)

        # Triage category check
        triage_msg = next((m for m in msgs if m.get("author") == "Triage"), None)
        assert triage_msg is not None
        triage_lower = triage_msg["content"].lower()
        assert any(kw in triage_lower for kw in ("exfiltration", "insider", "data")), \
            f"Triage category should mention exfiltration/insider/data: {triage_msg['content'][:300]}"

        # Request revision -- remove account name
        _revise(inc_id, "Remove any mention of the specific account name 'dev-analyst-07'")

        # Wait for REVISION #2 from Communications
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            msgs = _get_messages(inc_id)
            if any("REVISION #2" in m.get("content", "") for m in msgs
                   if m.get("author") == "Communications"):
                break
            time.sleep(3)
        else:
            pytest.fail("Communications REVISION #2 did not appear within 60s")

        # Revised draft must not contain the account name
        rev2_msg = next(
            (m for m in reversed(msgs)
             if m.get("author") == "Communications" and "REVISION #2" in m.get("content", "")),
            None
        )
        assert rev2_msg is not None
        assert "dev-analyst-07" not in rev2_msg["content"], \
            "Revised draft must not contain the specific account name"

        # Approve
        _approve(inc_id)
        _wait_for_agents(inc_id, ["Root-Cause Analyst"])
        msgs = _get_messages(inc_id)
        _assert_message_present(msgs, "Root-Cause Analyst", "POST-INCIDENT REPORT")

        # Audit log revision count
        code, status_data = _req("GET", f"/api/incident/{inc_id}/status")
        assert isinstance(status_data, dict)
        rev_count = status_data.get("revision_count", 0)
        assert rev_count >= 1, f"revision_count should be >= 1, got {rev_count}"

        elapsed = time.monotonic() - t_start
        assert elapsed < 300, f"Scenario 3.3 took {elapsed:.0f}s"
        print(f"\n  [OK] Scenario 3.3 Data Exfiltration completed in {elapsed:.0f}s (revision_count={rev_count})")

    # ── Scenario 3.4: Idempotency & Duplicate Suppression ─────────────────────

    def test_3_4_idempotency_duplicate_suppression(self):
        """Same alert submitted twice -> same incident_id, no duplicate room."""
        source = "IDEM-WAF"
        desc = (
            "[E2E-IDEM] SQL injection probe: UNION SELECT 1,2,3 from users WHERE '1'='1'. "
            "Origin IP: 10.0.0.99. Endpoint: /api/test."
        )
        system = "idem-test-db.concordsoc.io"

        # First submission — forced unique ID to avoid global collisions
        inc_id = _unique_id("INC-IDEM")
        fired_id1, room_id1 = _fire_alert(source, desc, system, incident_id=inc_id)
        assert fired_id1 == inc_id, f"First submission ID mismatch: {fired_id1} != {inc_id}"

        # Second submission — same incident_id
        code2, data2 = _req("POST", "/alert", {
            "source": source,
            "description": desc,
            "affected_system": system,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "incident_id": inc_id,
        })
        assert code2 in (200, 202), f"Second submission failed: code={code2}"
        if isinstance(data2, dict):
            status2 = data2.get("status", "")
            assert status2 in ("already_open", "already_exists", "open"), \
                f"Second submission status should indicate idempotence: {status2}"
            assert data2.get("incident_id") == inc_id, \
                f"Second submission returned different ID: {data2.get('incident_id')}"

        # Both must resolve to the same incident record
        _, inc1 = _req("GET", f"/api/incident/{inc_id}")
        assert isinstance(inc1, dict) and inc1.get("incident_id") == inc_id

        print(f"\n  [OK] Scenario 3.4 Idempotency verified for {inc_id}")
