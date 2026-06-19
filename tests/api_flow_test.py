"""
Concord -- Live API & Flow Test
================================
Tests all REST endpoints and the full incident lifecycle against a running
orchestrator on http://localhost:8000.

Uses unique timestamps in alert payloads to get fresh incidents without
needing to restart the server.

Run with:
    python tests/api_flow_test.py
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone

BASE = "http://127.0.0.1:8000"
PASS = 0
FAIL = 0

# Unique run tag so every test run gets new incident IDs
RUN_TAG = datetime.now(timezone.utc).strftime("%H%M%S")


def _req(method: str, path: str, body: dict | None = None) -> tuple[int, object]:
    url = BASE + path
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(url, data=data, method=method)
    if body:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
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
            return e.code, {}


def ok(label: str, note: str = "") -> None:
    global PASS
    PASS += 1
    suffix = f"  ({note})" if note else ""
    print(f"  [PASS] {label}{suffix}")


def fail(label: str, note: str = "") -> None:
    global FAIL
    FAIL += 1
    suffix = f"  ({note})" if note else ""
    print(f"  [FAIL] {label}{suffix}")


def section(title: str) -> None:
    print(f"\n[{title}]")


def fire_alert(source: str, description: str, system: str) -> tuple[int, dict]:
    """Fire a custom alert with a unique timestamp to avoid idempotence collisions."""
    ts = datetime.now(timezone.utc).isoformat()
    code, data = _req("POST", "/alert", {
        "source": source,
        "description": f"[{RUN_TAG}] {description}",
        "affected_system": system,
        "timestamp": ts,
    })
    return code, data if isinstance(data, dict) else {}


# ─────────────────────────────────────────────────────────────────────────────
# 1. Health & Infrastructure
# ─────────────────────────────────────────────────────────────────────────────
section("1. Health & Infrastructure")

code, data = _req("GET", "/health")
if code == 200 and isinstance(data, dict) and data.get("status") == "ok":
    ok("GET /health -> 200 ok")
else:
    fail("GET /health", f"code={code}")
    print("  Server is not reachable. Start it with: python start_all.py")
    sys.exit(1)

code, data = _req("GET", "/dashboard")
if code == 200:
    ok("GET /dashboard -> 200 (HTML served)")
else:
    fail("GET /dashboard", f"code={code}")

code, data = _req("GET", "/api/incidents")
if code == 200 and isinstance(data, list):
    ok(f"GET /api/incidents -> 200 ({len(data)} existing incidents)")
else:
    fail("GET /api/incidents", f"code={code}")

# ─────────────────────────────────────────────────────────────────────────────
# 2. Alert Intake -- Three unique scenarios
# ─────────────────────────────────────────────────────────────────────────────
section("2. Alert Intake -- Three Unique Scenarios")

code, data = fire_alert(
    source="WAF-TEST-01",
    description="SQL injection attempt: UNION SELECT against /api/users. 500 requests from 192.168.1.1.",
    system=f"test-db-{RUN_TAG}.internal"
)
if code == 202 and data.get("status") == "open":
    inc_sql = data["incident_id"]
    ok(f"POST /alert (SQL injection) -> open", f"id={inc_sql}")
else:
    fail("POST /alert SQL injection", f"code={code} status={data.get('status')}")
    sys.exit(1)

code, data = fire_alert(
    source="EDR-TEST-99",
    description="Ransomware footprint: bulk .locked file encryption on workstation. LockBit pattern detected.",
    system=f"test-pc-{RUN_TAG}.internal"
)
if code == 202 and data.get("status") == "open":
    inc_ransom = data["incident_id"]
    ok(f"POST /alert (ransomware) -> open", f"id={inc_ransom}")
else:
    fail("POST /alert ransomware", f"code={code} status={data.get('status')}")
    inc_ransom = data.get("incident_id", "INC-UNKNOWN2")

code, data = fire_alert(
    source="NET-FLOW-TEST",
    description="Data exfiltration: 40GB encrypted upload to mega.nz in 10 minutes from db-server.",
    system=f"test-replica-{RUN_TAG}.internal"
)
if code == 202 and data.get("status") == "open":
    inc_exfil = data["incident_id"]
    ok(f"POST /alert (data exfiltration) -> open", f"id={inc_exfil}")
else:
    fail("POST /alert data exfiltration", f"code={code} status={data.get('status')}")
    inc_exfil = data.get("incident_id", "INC-UNKNOWN3")

# ─────────────────────────────────────────────────────────────────────────────
# 3. Idempotence -- same exact payload returns same ID
# ─────────────────────────────────────────────────────────────────────────────
section("3. Idempotence")

# Fire with an explicit override incident_id
ts_now = datetime.now(timezone.utc).isoformat()
code, data = _req("POST", "/alert", {
    "source": "IDEM-TEST",
    "description": "Idempotence probe",
    "affected_system": "idem-host.internal",
    "timestamp": ts_now,
    "incident_id": "INC-IDEM-TEST"
})
first_status = data.get("status")
idem_id = data.get("incident_id")

# Re-submit the exact same incident_id
code2, data2 = _req("POST", "/alert", {
    "source": "IDEM-TEST",
    "description": "Idempotence probe",
    "affected_system": "idem-host.internal",
    "timestamp": ts_now,
    "incident_id": "INC-IDEM-TEST"
})
if data2.get("status") == "already_open" and data2.get("incident_id") == "INC-IDEM-TEST":
    ok("Re-submitting same incident_id returns already_open with same ID")
else:
    fail("Idempotence check", f"status={data2.get('status')} id={data2.get('incident_id')}")

# ─────────────────────────────────────────────────────────────────────────────
# 4. Demo trigger scenarios
# ─────────────────────────────────────────────────────────────────────────────
section("4. Demo Trigger Endpoint")

code, data = _req("POST", "/api/demo/trigger", {"scenario": "sql_injection"})
if code == 202 and data.get("status") in ("open", "already_open"):
    ok(f"POST /api/demo/trigger sql_injection -> {data.get('status')}")
else:
    fail("POST /api/demo/trigger sql_injection", f"code={code}")

# ─────────────────────────────────────────────────────────────────────────────
# 5. Error Handling
# ─────────────────────────────────────────────────────────────────────────────
section("5. Error Handling")

code, _ = _req("POST", "/api/demo/trigger", {"scenario": "unknown_xyz"})
if code == 400:
    ok("POST /api/demo/trigger unknown scenario -> 400 Bad Request")
else:
    fail("Unknown scenario should return 400", f"got {code}")

code, _ = _req("GET", "/api/incident/INC-DOES-NOT-EXIST/status")
if code == 404:
    ok("GET /api/incident/<unknown>/status -> 404 Not Found")
else:
    fail("Unknown incident status should return 404", f"got {code}")

code, _ = _req("GET", "/api/incident/INC-DOES-NOT-EXIST")
if code == 404:
    ok("GET /api/incident/<unknown> -> 404 Not Found")
else:
    fail("Unknown incident detail should return 404", f"got {code}")

# ─────────────────────────────────────────────────────────────────────────────
# 6. Wait for simulation to complete
# ─────────────────────────────────────────────────────────────────────────────
section("6. Simulation Progression (waiting 14s for all agents to complete...)")
time.sleep(14)

code, status_data = _req("GET", f"/api/incident/{inc_sql}/status")
if code != 200 or not isinstance(status_data, dict):
    fail("Could not fetch incident status", f"code={code}")
    status_data = {}
    agents = {}
else:
    agents = status_data.get("agents", {})
    ok(f"GET /api/incident/{inc_sql}/status -> 200")

for agent in ("Triage", "Forensics", "Containment", "Communications"):
    agent_state = agents.get(agent)
    if agent_state == "complete":
        ok(f"{agent} = complete")
    else:
        fail(f"{agent} should be complete", f"state={agent_state}")

root_state = agents.get("Root-Cause Analyst", "dormant")
if root_state == "dormant":
    ok("Root-Cause Analyst = dormant (waiting for APPROVE -- correct)")
else:
    fail("Root-Cause Analyst should be dormant before APPROVE", f"state={root_state}")

# ─────────────────────────────────────────────────────────────────────────────
# 7. Message Feed Validation
# ─────────────────────────────────────────────────────────────────────────────
section("7. Message Feed Validation")

code, msgs = _req("GET", f"/api/incident/{inc_sql}/messages")
if code == 200 and isinstance(msgs, list):
    ok(f"Message feed -> {len(msgs)} messages")
else:
    fail("Message feed request failed", f"code={code}")
    msgs = []

if len(msgs) >= 4:
    ok(f"Message count >= 4 ({len(msgs)} total)")
else:
    fail("Expected at least 4 messages", f"got {len(msgs)}")

for author in ("Triage", "Forensics", "Containment", "Communications"):
    found = any(m.get("author") == author for m in msgs)
    ok(f"Message from {author} present") if found else fail(f"No message from {author}")

for keyword, author_filter in [
    ("TRIAGE CLASSIFICATION", "Triage"),
    ("FORENSICS FINDINGS", "Forensics"),
    ("CONTAINMENT PLAN", "Containment"),
    ("PENDING APPROVAL", "Communications"),
]:
    found = any(keyword in m.get("content", "") for m in msgs if m.get("author") == author_filter)
    ok(f"{author_filter} message contains '{keyword}'") if found else fail(f"'{keyword}' missing from {author_filter} message")

if msgs:
    first_id = msgs[0]["id"]
    code, since_msgs = _req("GET", f"/api/incident/{inc_sql}/messages?since={first_id}")
    if code == 200 and isinstance(since_msgs, list) and len(since_msgs) == len(msgs) - 1:
        ok(f"Incremental since_id polling returns {len(since_msgs)} messages (correct)")
    else:
        n = len(since_msgs) if isinstance(since_msgs, list) else "err"
        fail("Incremental since_id polling", f"expected {len(msgs)-1}, got {n}")

rev_count = status_data.get("revision_count", 0)
ok(f"revision_count = {rev_count}") if rev_count >= 1 else fail("revision_count should be >= 1", f"got {rev_count}")

# ─────────────────────────────────────────────────────────────────────────────
# 8. Agent Status API -- manual endpoints
# ─────────────────────────────────────────────────────────────────────────────
section("8. Agent Status API")

code, inc_detail = _req("GET", f"/api/incident/{inc_sql}")
if code == 200 and isinstance(inc_detail, dict) and inc_detail.get("incident_id") == inc_sql:
    ok(f"GET /api/incident/{inc_sql} -> incident detail correct")
else:
    fail("GET incident detail", f"code={code}")

code, _ = _req("POST", "/api/agent-status", {"incident_id": inc_sql, "agent": "Triage", "status": "complete"})
ok("POST /api/agent-status -> accepted") if code == 200 else fail("POST /api/agent-status", f"code={code}")

code, _ = _req("POST", "/api/message", {"incident_id": inc_sql, "author": "TestSuite", "content": "Automated test probe"})
ok("POST /api/message -> recorded") if code == 200 else fail("POST /api/message", f"code={code}")

# ─────────────────────────────────────────────────────────────────────────────
# 9. Human APPROVE -> Root-Cause + CLOSED
# ─────────────────────────────────────────────────────────────────────────────
section("9. Human APPROVE -> Root-Cause Analyst + CLOSED")

code, data = _req("POST", "/api/demo/action", {"incident_id": inc_sql, "action": "approve"})
if code == 200 and isinstance(data, dict) and data.get("status") == "ok":
    ok("POST /api/demo/action (approve) -> ok")
else:
    fail("POST /api/demo/action approve", f"code={code} data={data}")

print("  (waiting 5s for Root-Cause Analyst...)")
time.sleep(5)

code, final = _req("GET", f"/api/incident/{inc_sql}/status")
if code == 200 and isinstance(final, dict):
    inc_state = final.get("incident", {}).get("state")
    root_state = final.get("agents", {}).get("Root-Cause Analyst")
    ok(f"Incident state = CLOSED") if inc_state == "closed" else fail("Incident should be closed", f"state={inc_state}")
    ok("Root-Cause Analyst = complete") if root_state == "complete" else fail("Root-Cause Analyst not complete", f"state={root_state}")

    code2, all_msgs = _req("GET", f"/api/incident/{inc_sql}/messages")
    if isinstance(all_msgs, list):
        has_report = any(
            m.get("author") == "Root-Cause Analyst" and "POST-INCIDENT REPORT" in m.get("content", "")
            for m in all_msgs
        )
        ok("Root-Cause Analyst POST-INCIDENT REPORT present") if has_report else fail("POST-INCIDENT REPORT message missing")
else:
    fail("Could not fetch final status", f"code={code}")

# ─────────────────────────────────────────────────────────────────────────────
# 10. REVISE Flow
# ─────────────────────────────────────────────────────────────────────────────
section("10. REVISE Flow (Ransomware incident)")

time.sleep(3)
code, data = _req("POST", "/api/demo/action", {
    "incident_id": inc_ransom,
    "action": "revise",
    "feedback": "Please include estimated recovery time."
})
ok("POST /api/demo/action (revise) -> ok") if (code == 200 and isinstance(data, dict) and data.get("status") == "ok") else fail("POST /api/demo/action revise", f"code={code}")

print("  (waiting 5s for revised draft...)")
time.sleep(5)

code, revise_msgs = _req("GET", f"/api/incident/{inc_ransom}/messages")
if isinstance(revise_msgs, list):
    has_revision2 = any("REVISION #2" in m.get("content", "") for m in revise_msgs)
    has_human_revise = any("REVISE" in m.get("content", "") and m.get("author") == "Human Analyst" for m in revise_msgs)
    ok("Human Analyst REVISE message in feed") if has_human_revise else fail("Human Analyst REVISE message missing")
    ok("Communications REVISION #2 draft present") if has_revision2 else fail("REVISION #2 draft missing")
else:
    fail("Could not fetch ransomware messages", f"code={code}")

# ─────────────────────────────────────────────────────────────────────────────
# 11. Audit Log Export (JSONL)
# ─────────────────────────────────────────────────────────────────────────────
section("11. Audit Log Export (JSONL)")

code, export_data = _req("GET", f"/api/incident/{inc_sql}/export")
if code == 200 and isinstance(export_data, str):
    lines = [l for l in export_data.strip().split("\n") if l]
    try:
        first = json.loads(lines[0])
        ok(f"Export line 1 = incident_metadata ({len(lines)} total JSONL lines)") if first.get("event") == "incident_metadata" else fail("Export line 1 wrong event", f"got {first.get('event')}")
        ok(f"Export has {len(lines)} lines") if len(lines) >= 3 else fail("Export too few lines", f"got {len(lines)}")
        all_valid = all(json.loads(l) for l in lines)
        ok("All export lines are valid JSON") if all_valid else fail("Some export lines invalid JSON")
    except Exception as e:
        fail("Export JSONL parse error", str(e))
else:
    fail("GET /api/incident/export failed", f"code={code}")

# ─────────────────────────────────────────────────────────────────────────────
# 12. Incidents List
# ─────────────────────────────────────────────────────────────────────────────
section("12. Incidents List & State")

code, all_incs = _req("GET", "/api/incidents")
if code == 200 and isinstance(all_incs, list):
    ok(f"GET /api/incidents -> {len(all_incs)} incidents total")
    ids_in_list = [i["incident_id"] for i in all_incs]
    for iid in (inc_sql, inc_ransom, inc_exfil):
        ok(f"Incident {iid} present in list") if iid in ids_in_list else fail(f"Incident {iid} missing from list")
    closed = [i for i in all_incs if i.get("state") == "closed"]
    ok(f"{len(closed)} closed incident(s) in list") if closed else fail("No closed incidents in list")
else:
    fail("GET /api/incidents list", f"code={code}")

# ─────────────────────────────────────────────────────────────────────────────
# Results
# ─────────────────────────────────────────────────────────────────────────────
total = PASS + FAIL
print(f"\n{'='*48}")
print(f"  CONCORD LIVE API TEST RESULTS  (run={RUN_TAG})")
print(f"{'='*48}")
print(f"  PASSED : {PASS}/{total}")
if FAIL:
    print(f"  FAILED : {FAIL}/{total}")
print(f"{'='*48}")
sys.exit(0 if FAIL == 0 else 1)
