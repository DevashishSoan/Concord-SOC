"""
Concord — Dynamic Mock Simulation Engine

Generates realistic, custom agent message sequences dynamically based on the 
incoming alert source, system, and description. Provides a fully interactive 
playground for testing any security scenario offline.
"""
from __future__ import annotations

import asyncio
import re
import json
from datetime import datetime, timezone
from orchestrator import state

def generate_simulation_data(alert: dict) -> dict:
    """Generate custom agent posts dynamically based on the actual alert fields."""
    source = alert.get("source", "UNKNOWN-DETECTOR")
    system = alert.get("affected_system", "unknown-host.internal")
    desc = alert.get("description", "Anomalous system behavior detected.")
    
    desc_lower = desc.lower()
    
    # 1. Determine Triage values
    severity = "High"
    category = "Intrusion Detection"
    
    if "ransomware" in desc_lower or "lockbit" in desc_lower or "encrypt" in desc_lower or "locked" in desc_lower:
        severity = "Critical"
        category = "Ransomware"
    elif "sql" in desc_lower or "union" in desc_lower or "injection" in desc_lower:
        severity = "High"
        category = "SQL Injection"
    elif "exfiltration" in desc_lower or "mega.nz" in desc_lower or "upload" in desc_lower or "leak" in desc_lower:
        severity = "High"
        category = "Data Exfiltration"
    elif "brute" in desc_lower or "password" in desc_lower or "login" in desc_lower:
        severity = "Medium"
        category = "Brute Force"
    elif "privilege" in desc_lower or "root" in desc_lower or "admin" in desc_lower:
        severity = "High"
        category = "Privilege Escalation"
    elif "dos" in desc_lower or "ddos" in desc_lower or "flood" in desc_lower:
        severity = "Medium"
        category = "Denial of Service"
    
    # 2. Extract potential IP address or domain
    ips = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', desc)
    ip_str = ips[0] if ips else "185.220.101.47"
    
    cves = re.findall(r'CVE-\d{4}-\d{4,7}', desc)
    cve_str = cves[0] if cves else "None identified"
    
    # Triage classification
    triage = (
        f"🔍 TRIAGE CLASSIFICATION\n"
        f"Severity: {severity}\n"
        f"Category: {category}\n"
        f"Summary: An anomalous security event was flagged by {source} affecting {system}. "
        f"The telemetry signature is consistent with {category} activity. "
        f"Detailed investigation has been dispatched to Forensics."
    )
    
    # Forensics investigation
    forensics = (
        f"🔬 FORENSICS FINDINGS\n"
        f"Attack Vector: Exploitation attempt targeting {system} matching the pattern: {desc}.\n"
        f"CVE References: {cve_str}\n"
        f"Indicators of Compromise (IoCs):\n"
        f"  • {ip_str} (Attacker Source IP)\n"
        f"  • Session signature: custom-payload-hash\n"
        f"Affected Assets: {system} (active state, local configuration ports)"
    )
    
    # Containment rules
    containment = (
        f"🛡️ CONTAINMENT PLAN\n"
        f"Isolation Steps:\n"
        f"  1. Isolate the affected host {system} at the subnet layer immediately\n"
        f"  2. Apply firewall rules blocking outbound and inbound traffic from {ip_str}\n"
        f"  3. Terminate all active administrative sessions on {system}\n"
        f"Access Rules:\n"
        f"  • BLOCK: {ip_str}/32\n"
        f"  • REVOKE: Session tokens for services on {system}\n"
        f"Rollback Plan:\n"
        f"  Rebuild credentials, run vulnerability scan on {system}, and restore routing rules."
    )
    
    # For Comms drafts, sanitize sensitive/forbidden details
    desc_clean_v1 = re.sub(r'(?i)ryuk(?:_variant_[a-z0-9]+)?', 'ransomware', desc)
    desc_clean_v2 = re.sub(r'(?i)ryuk(?:_variant_[a-z0-9]+)?', 'ransomware', desc)
    desc_clean_v2 = re.sub(r'(?i)dev-analyst-07', 'an analyst account', desc_clean_v2)

    # Communications draft (v1)
    comms_v1 = (
        f"📢 CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL] (REVISION #1)\n\n"
        f"Subject: Security Notice — System Verification Underway\n\n"
        f"Dear Valued Customer,\n\n"
        f"We are writing to let you know that our security filters flagged anomalous traffic patterns on {system}. "
        f"We have successfully isolated the affected node and blocked the source IP address.\n\n"
        f"No customer data has been exposed, and no action is required on your part.\n\n"
        f"[DRAFT — Pending Human Analyst approval before any external distribution]\n"
        f"---\n"
        f"📋 INTERNAL SUMMARY [PENDING APPROVAL] (REVISION #1)\n"
        f"Severity: {severity}\n"
        f"Category: {category}\n"
        f"Attack vector: Pattern matching {desc_clean_v1}\n"
        f"Affected assets: {system}\n"
        f"Containment status: isolated network node, firewall block rules active.\n"
        f"Customer impact: No exposure detected at this stage."
    )
    
    # Communications draft (v2)
    comms_v2 = (
        f"📢 CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL] (REVISION #2)\n\n"
        f"Subject: UPDATE: Incident Contained and System Restored\n\n"
        f"Dear Valued Customer,\n\n"
        f"This is an update regarding the security alert for {system}. We have verified that the firewall rule blocks are fully active and threat is contained.\n\n"
        f"All client operations remain fully secure and unaffected. We apologize for the interruption.\n\n"
        f"[DRAFT — Pending Human Analyst approval before any external distribution]\n"
        f"---\n"
        f"📋 INTERNAL SUMMARY [PENDING APPROVAL] (REVISION #2)\n"
        f"Severity: {severity}\n"
        f"Category: {category}\n"
        f"Attack vector: Pattern matching {desc_clean_v2}\n"
        f"Affected assets: {system}\n"
        f"Containment status: Subsystem completely verified, safe, and restored."
    )
    
    # Post-incident report
    report = (
        f"📊 POST-INCIDENT REPORT — {{incident_id}}\n"
        f"Report Author: Root-Cause Analyst\n"
        f"Generated: {{now}}\n"
        f"Status: CLOSED\n\n"
        f"── INCIDENT SUMMARY ──────────────────────────────────────────────────────────\n"
        f"A {severity} severity incident involving {category} was detected by {source}, investigated, contained, and archived.\n\n"
        f"── CHRONOLOGICAL TIMELINE ────────────────────────────────────────────────────\n"
        f"  • Triage: Classified severity as {severity}\n"
        f"  • Forensics: Investigated CVEs ({cve_str}) and attacker IP ({ip_str})\n"
        f"  • Containment: Isolated host {system} and blocked source IP\n"
        f"  • Communications: Submitted customer notification draft\n"
        f"  • Human Analyst: Approved draft\n\n"
        f"── ROOT CAUSE ────────────────────────────────────────────────────────────────\n"
        f"Unauthenticated request vectors matching pattern: {desc}.\n\n"
        f"── IMPACT ASSESSMENT ─────────────────────────────────────────────────────────\n"
        f"{system} compromised at boundaries. Internal credentials unaffected.\n\n"
        f"── RESPONSE ACTIONS TAKEN ───────────────────────────────────────────────────\n"
        f"1. Disabled traffic paths to {system}. 2. Firewall block rule set.\n\n"
        f"── LESSONS LEARNED ──────────────────────────────────────────────────────────\n"
        f"Enable stricter input filtering policies and monitor outbound traffic rates.\n\n"
        f"── RECOMMENDATIONS ──────────────────────────────────────────────────────────\n"
        f"Implement active credential rotations and upgrade local system configurations.\n\n"
        f"── INCIDENT CLOSED ───────────────────────────────────────────────────────────"
    )
    
    return {
        "severity": severity,
        "triage": triage,
        "forensics": forensics,
        "containment": containment,
        "comms_v1": comms_v1,
        "comms_v2": comms_v2,
        "report": report
    }


async def simulate_mock_incident(incident_id: str, scenario: str) -> None:
    """Simulate the progression of the incident in the background (Mock Mode)."""
    inc = state.get_incident(incident_id)
    if not inc:
        return
        
    alert_dict = json.loads(inc.get("alert_json") or "{}")
    data = generate_simulation_data(alert_dict)

    # 1. Triage starts
    state.set_agent_state(incident_id, "Triage", "active")
    await asyncio.sleep(2)
    state.append_message(incident_id, "Triage", data["triage"])
    state.set_agent_state(incident_id, "Triage", "complete")

    # If critical, simulate Duty Manager sign-off
    if data["severity"] == "Critical":
        await asyncio.sleep(1)
        esc_msg = "🚨 ESCALATION NOTICE: Incident severity is CRITICAL. Escalating to Duty Manager (@SecurityManager) for priority sign-off."
        state.append_message(incident_id, "Orchestrator", esc_msg)
        await asyncio.sleep(2)
        ack_msg = "👤 @SecurityManager: Escalation received and verified. Proceeding with containment."
        state.append_message(incident_id, "Security Manager", ack_msg)

    # 2. Forensics starts
    state.set_agent_state(incident_id, "Forensics", "active")
    await asyncio.sleep(2)
    state.append_message(incident_id, "Forensics", data["forensics"])
    state.set_agent_state(incident_id, "Forensics", "complete")

    # 3. Containment starts
    state.set_agent_state(incident_id, "Containment", "active")
    await asyncio.sleep(2)
    state.append_message(incident_id, "Containment", data["containment"])
    state.set_agent_state(incident_id, "Containment", "complete")

    # 4. Communications starts (The Gate opens)
    state.set_agent_state(incident_id, "Communications", "active")
    await asyncio.sleep(2)
    state.append_message(incident_id, "Communications", data["comms_v1"])
    state.set_agent_state(incident_id, "Communications", "complete")


async def handle_mock_action(incident_id: str, action: str, feedback: str | None = None) -> None:
    """Handle human actions (approve/revise) in Mock Mode."""
    inc = state.get_incident(incident_id)
    if not inc:
        return

    alert_dict = json.loads(inc.get("alert_json") or "{}")
    data = generate_simulation_data(alert_dict)

    if action.lower() == "revise":
        # 1. Post the human revision request
        fb_content = f"@Communications REVISE: {feedback or 'Please clarify the mitigation steps.'}"
        state.append_message(incident_id, "Human Analyst", fb_content)
        state.set_incident_state(incident_id, "pending_approval")

        # 2. Communications responds
        state.set_agent_state(incident_id, "Communications", "active")
        await asyncio.sleep(2)

        # Dynamically calculate the next revision number
        messages = state.get_messages(incident_id)
        count = sum(1 for m in messages if m["author"] == "Communications" and "REVISION #" in m["content"])
        rev_num = count + 1
        print(f"DEBUG REVISE: incident_id={incident_id} count={count}, rev_num={rev_num}, messages_count={len(messages)}")

        rev_text = data["comms_v2"].replace("REVISION #2", f"REVISION #{rev_num}")

        state.append_message(incident_id, "Communications", rev_text)
        state.set_agent_state(incident_id, "Communications", "complete")

    elif action.lower() == "approve":
        # 1. Post the human approval
        app_content = "@Root-Cause Analyst APPROVE"
        state.append_message(incident_id, "Human Analyst", app_content)
        state.set_incident_state(incident_id, "approved")

        # 2. Root-Cause Analyst reports
        state.set_agent_state(incident_id, "Root-Cause Analyst", "active")
        await asyncio.sleep(2)
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        report_content = data["report"].format(incident_id=incident_id, now=now_str)
        state.append_message(incident_id, "Root-Cause Analyst", report_content)
        state.set_agent_state(incident_id, "Root-Cause Analyst", "complete")

        # 3. Close the incident
        state.set_incident_state(incident_id, "closed")
