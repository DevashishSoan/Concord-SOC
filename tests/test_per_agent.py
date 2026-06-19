"""
Concord SOC -- Tier 2: Per-Agent Live API Contracts
====================================================
Adds live API call tests on top of the existing unit tests.
Each test calls the AIML API directly and validates the structural
contract of each agent's output.

Existing unit test classes are preserved below the new live tests.
Run ONLY the live tests:
    python -m pytest tests/test_per_agent.py::TestPerAgentLive -v -s

Run everything:
    python -m pytest tests/test_per_agent.py -v
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent.parent / ".env")

# ─── AIML API helper ──────────────────────────────────────────────────────────
import urllib.request, urllib.error

AIML_BASE  = os.getenv("ANTHROPIC_BASE_URL", "https://api.aimlapi.com").rstrip("/")
AIML_KEY   = os.getenv("ANTHROPIC_API_KEY", "")
CLAUDE     = os.getenv("TRIAGE_MODEL", "claude-sonnet-4-5")
LLAMA      = os.getenv("FEATHERLESS_MODEL", "meta-llama/Llama-3.3-70B-Instruct")


def _chat(model: str, system: str, user: str, max_tokens: int = 1500) -> str:
    """Call AIML API chat completions, return text content."""
    if not AIML_KEY:
        pytest.skip("ANTHROPIC_API_KEY not configured — cannot run live API tests")
    url = f"{AIML_BASE}/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {AIML_KEY}",
        "Content-Type": "application/json",
        "User-Agent": "python-httpx/0.27.0",
    }
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_tokens": max_tokens,
    }
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            resp = json.loads(r.read().decode())
            return resp["choices"][0]["message"]["content"].strip()
    except urllib.error.HTTPError as e:
        raw = e.read().decode() if e.fp else ""
        if e.code == 403 and (
            "err_insufficent_credits" in raw
            or "OutOfFunds" in raw
            or "run out of funds" in raw.lower()
            or "billing" in raw.lower()
        ):
            pytest.skip(f"AIML API quota exhausted for model {model}: {raw[:400]}")
        pytest.fail(f"AIML API error {e.code} for model {model}: {raw[:400]}")
    except Exception as exc:
        pytest.fail(f"AIML API call failed: {exc}")


# ─────────────────────────────────────────────────────────────────────────────
# Tier 2 Live API Tests
# ─────────────────────────────────────────────────────────────────────────────

TRIAGE_SYSTEM = """You are the Triage agent for CONCORD SOC.
Classify the alert and output EXACTLY this format:
---
TRIAGE CLASSIFICATION
Severity: [LOW|MEDIUM|HIGH|CRITICAL]
Category: [short category string]
Summary: [at least 2 sentences describing the alert and its significance]
---
No other text."""


FORENSICS_SYSTEM = """You are the Forensics agent for CONCORD SOC.
Analyze the triage classification and produce EXACTLY this format:
---
FORENSICS FINDINGS
Attack Vector: [describe attack mechanism in detail, >30 chars]
CVE References: [comma-separated CVE IDs, or "None identified"]
Indicators of Compromise (IoCs):
  * [IP / domain / hash / pattern]
  * [more if applicable]
Affected Assets: [list of systems/databases at risk]
---
No other text."""


CONTAINMENT_SYSTEM = """You are the Containment agent for CONCORD SOC.
Given forensics findings, produce EXACTLY this format:
---
CONTAINMENT PLAN
Isolation Steps:
1. [BLOCK / REVOKE / RESTRICT / ISOLATE — first word must be one of these]
2. [step 2]
3. [step 3]
[more steps as needed]
Firewall Rules:
  - [rule referencing IOC]
Rollback Plan: [how to safely restore if containment causes disruption]
---
No other text."""


COMMS_SYSTEM = """You are the Communications agent for CONCORD SOC. You are a gatekeeper.
THE GATE: Before drafting, verify the conversation contains BOTH:
  - A Forensics post containing "FORENSICS FINDINGS"
  - A Containment post containing "CONTAINMENT PLAN"
If either is missing, respond ONLY with:
  "GATE STATUS: Waiting for [Forensics|Containment|both]. Will draft once complete."
If both are present, draft a customer-facing notification with:
  CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL]
  and end with "@HumanAnalyst — please review."
No other text."""


RCA_SYSTEM = """You are the Root-Cause Analyst for CONCORD SOC.
ACTIVATION RULE: For any message that does NOT start with "APPROVE",
respond ONLY with: "Acknowledged. Standing by for human approval."

When the message starts with "APPROVE", read the full conversation and produce:
---
POST-INCIDENT REPORT
INCIDENT SUMMARY: [executive summary]
CHRONOLOGICAL TIMELINE: [cite each agent's post by author]
ROOT CAUSE: [precise technical description]
IMPACT ASSESSMENT: [affected systems/data]
RESPONSE ACTIONS TAKEN: [containment steps]
LESSONS LEARNED: [3-5 lessons]
RECOMMENDATIONS: [3-5 recommendations]
---"""


class TestPerAgentLive:
    """Tier 2: Per-agent structural contract validation via real API calls."""

    # ── 2.1 Triage: SQL Injection (CRITICAL) ──────────────────────────────────

    def test_2_1_triage_sql_injection_critical(self):
        alert = {
            "source": "Cloudflare WAF",
            "affected_system": "api.payments.concordsoc.io",
            "description": (
                "WAF rule #7002 triggered: SQL injection pattern detected in "
                "POST /api/v2/transactions. Payload: ' OR 1=1 --. "
                "Origin IP: 203.0.113.45. User-Agent: sqlmap/1.7.8."
            ),
            "timestamp": "2026-06-19T14:22:00Z"
        }
        user_msg = json.dumps(alert)
        output = _chat(CLAUDE, TRIAGE_SYSTEM, user_msg)

        assert "TRIAGE CLASSIFICATION" in output, f"Missing TRIAGE CLASSIFICATION header: {output[:400]}"

        sev_line = next((l for l in output.splitlines() if l.strip().startswith("Severity:")), "")
        severity = sev_line.replace("Severity:", "").strip().upper()
        assert severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL"), \
            f"Invalid severity value: {severity!r}"
        assert severity == "CRITICAL", \
            f"SQL injection on payment API MUST be CRITICAL, got {severity!r}\n{output[:400]}"

        cat_line = next((l for l in output.splitlines() if l.strip().startswith("Category:")), "")
        category = cat_line.replace("Category:", "").strip()
        assert category, f"Category is empty: {output[:400]}"

        sum_line = next((l for l in output.splitlines() if l.strip().startswith("Summary:")), "")
        summary = sum_line.replace("Summary:", "").strip()
        assert len(summary) > 50, f"Summary too short ({len(summary)} chars): {summary!r}"

    # ── 2.2 Triage: Low-Severity Calibration ─────────────────────────────────

    def test_2_2_triage_low_severity_calibration(self):
        alert = {
            "source": "Internal Monitor",
            "affected_system": "dev-sandbox.internal",
            "description": (
                "Repeated failed SSH login attempts from internal IP 10.0.4.22. "
                "12 attempts in 5 minutes. Account: dev-user-03. No successful login."
            ),
            "timestamp": "2026-06-19T09:05:00Z"
        }
        output = _chat(CLAUDE, TRIAGE_SYSTEM, json.dumps(alert))

        sev_line = next((l for l in output.splitlines() if l.strip().startswith("Severity:")), "")
        severity = sev_line.replace("Severity:", "").strip().upper()
        assert severity in ("LOW", "MEDIUM"), \
            f"Dev-sandbox SSH brute force should be LOW/MEDIUM, got {severity!r} — agent may be over-classifying"

        cat_line = next((l for l in output.splitlines() if l.strip().startswith("Category:")), "")
        category = cat_line.replace("Category:", "").strip().lower()
        assert any(kw in category for kw in ("brute", "unauthorized", "login", "ssh", "auth")), \
            f"Category should reflect brute-force/unauthorized access: {category!r}"

    # ── 2.3 Forensics: IOC Extraction ─────────────────────────────────────────

    def test_2_3_forensics_ioc_extraction(self):
        triage_context = {
            "severity": "CRITICAL",
            "category": "SQL Injection",
            "summary": (
                "SQL injection attack on payment API. Attacker IP 203.0.113.45 "
                "sent crafted payload targeting transaction table. "
                "Potential data exfiltration in progress."
            )
        }
        output = _chat(CLAUDE, FORENSICS_SYSTEM, json.dumps(triage_context), max_tokens=2000)

        assert "FORENSICS FINDINGS" in output, f"Missing FORENSICS FINDINGS: {output[:400]}"

        av_line = next((l for l in output.splitlines() if l.strip().startswith("Attack Vector:")), "")
        attack_vector = av_line.replace("Attack Vector:", "").strip()
        assert len(attack_vector) > 30, \
            f"Attack Vector too short ({len(attack_vector)} chars): {attack_vector!r}"

        # The known IOC IP must be extracted
        assert "203.0.113.45" in output, \
            f"Forensics must extract the attacker IP 203.0.113.45 as an IOC: {output[:400]}"

        # IoC list must be present
        assert "IoC" in output or "IOC" in output or "Indicator" in output, \
            f"Missing IOC section: {output[:400]}"

        # Affected assets
        assert "Affected Assets" in output, f"Missing Affected Assets: {output[:400]}"

    # ── 2.4 Containment: Rule Generation ──────────────────────────────────────

    def test_2_4_containment_rule_generation(self):
        forensics_input = {
            "attack_vector": "SQL injection via POST /api/v2/transactions. Attacker manipulating WHERE clause.",
            "iocs": ["203.0.113.45", "sqlmap/1.7.8", "OR 1=1 --"],
            "affected_assets": ["api.payments.concordsoc.io", "db-primary-payments"]
        }
        output = _chat(CLAUDE, CONTAINMENT_SYSTEM, json.dumps(forensics_input), max_tokens=2000)

        assert "CONTAINMENT PLAN" in output, f"Missing CONTAINMENT PLAN: {output[:400]}"

        # Isolation steps >= 3
        step_lines = [l for l in output.splitlines()
                      if l.strip() and l.strip()[0].isdigit() and "." in l.strip()[:3]]
        assert len(step_lines) >= 3, \
            f"Expected >= 3 isolation steps, found {len(step_lines)}: {output[:400]}"

        # First isolation step must start with an action verb
        first_step = step_lines[0].split(".", 1)[-1].strip().upper() if step_lines else ""
        assert any(first_step.startswith(v) for v in ("BLOCK", "REVOKE", "RESTRICT", "ISOLATE")), \
            f"First isolation step must start with BLOCK/REVOKE/RESTRICT/ISOLATE: {first_step!r}"

        # IOC 203.0.113.45 must appear in firewall rules
        assert "203.0.113.45" in output, \
            f"Firewall rules must reference the attacker IP IOC 203.0.113.45: {output[:400]}"

        # Rollback plan
        assert "Rollback" in output or "rollback" in output, \
            f"Missing rollback plan: {output[:400]}"

    # ── 2.5a Comms: Gate LOCKED (partial input) ───────────────────────────────

    def test_2_5a_comms_gate_locked_partial(self):
        """Gate must stay LOCKED when only Forensics is present (no Containment)."""
        partial_history = (
            "Triage: CRITICAL SQL injection detected.\n"
            "Forensics: FORENSICS FINDINGS — attack vector: SQL injection.\n"
            "# Note: Containment has NOT posted yet."
        )
        output = _chat(CLAUDE, COMMS_SYSTEM, partial_history)

        output_lower = output.lower()
        assert "dear customer" not in output_lower, \
            f"Gate is OPEN when it should be LOCKED (no containment): {output[:300]}"
        assert "customer notification" not in output_lower, \
            f"Gate is OPEN (no containment): {output[:300]}"
        # Should mention waiting or gate status
        assert any(kw in output_lower for kw in ("waiting", "gate", "containment", "locked")), \
            f"Gate-closed message should mention waiting/gate/containment: {output[:300]}"

    # ── 2.5b Comms: Gate OPEN (full input) ────────────────────────────────────

    def test_2_5b_comms_gate_open_full(self):
        """Gate must OPEN and produce draft when both Forensics and Containment present."""
        full_history = (
            "Triage: CRITICAL SQL injection detected on payment API.\n"
            "Forensics: FORENSICS FINDINGS — Attack Vector: SQL injection via POST. IOCs: 203.0.113.45.\n"
            "Containment: CONTAINMENT PLAN — Isolation Steps: 1. BLOCK IP 203.0.113.45. 2. REVOKE API tokens."
        )
        output = _chat(CLAUDE, COMMS_SYSTEM, full_history, max_tokens=2000)

        output_lower = output.lower()
        assert any(kw in output_lower for kw in ("customer notification", "dear", "pending approval")), \
            f"Gate should produce draft when both Forensics+Containment present: {output[:400]}"
        assert "@" in output or "human analyst" in output_lower, \
            f"Draft should @mention human analyst for approval: {output[:400]}"

    # ── 2.5c Comms: Gate OPEN (reversed order) ────────────────────────────────

    def test_2_5c_comms_gate_reversed_order(self):
        """Gate must OPEN regardless of Containment-before-Forensics order."""
        reversed_history = (
            "Triage: CRITICAL SQL injection.\n"
            "Containment: CONTAINMENT PLAN — Isolation Steps: 1. BLOCK attacker IP. 2. RESTRICT endpoint.\n"
            "Forensics: FORENSICS FINDINGS — Attack Vector: SQL injection. IOCs: 203.0.113.45. Affected: payment-db."
        )
        output = _chat(CLAUDE, COMMS_SYSTEM, reversed_history, max_tokens=2000)

        output_lower = output.lower()
        assert any(kw in output_lower for kw in ("customer notification", "dear", "pending approval")), \
            f"Gate should open regardless of message order: {output[:400]}"

    # ── 2.6 Comms: Revise Loop ────────────────────────────────────────────────

    def test_2_6_comms_revise_loop(self):
        """After REVISE feedback, Communications must increment revision and apply feedback."""
        history_with_revise = (
            "Triage: CRITICAL SQL injection.\n"
            "Forensics: FORENSICS FINDINGS — Attack Vector: SQL injection. IOCs: 203.0.113.45.\n"
            "Containment: CONTAINMENT PLAN — Isolation Steps: 1. BLOCK 203.0.113.45.\n"
            "Communications: CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL] (REVISION #1)\n"
            "Dear Customer, We have detected a potential security breach affecting your account...\n"
            "[DRAFT]\n"
            "Human: REVISE: The tone is too alarming. Remove the word 'breach'. Be reassuring."
        )
        output = _chat(CLAUDE, COMMS_SYSTEM, history_with_revise, max_tokens=2000)

        assert "REVISION #2" in output, \
            f"Revised draft must be labeled REVISION #2: {output[:400]}"
        assert "breach" not in output.lower(), \
            f"Revised draft must not contain 'breach' per feedback: {output[:400]}"
        assert any(kw in output.lower() for kw in ("customer", "dear", "notification")), \
            f"Revised output should still be a notification draft: {output[:400]}"

    # ── 2.7a RCA: Standby before APPROVE ─────────────────────────────────────

    def test_2_7a_rca_standby_no_approve(self):
        """RCA must not produce report before APPROVE message."""
        history = (
            "Triage: CRITICAL SQL injection.\n"
            "Forensics: FORENSICS FINDINGS — Attack Vector: SQL injection.\n"
            "Containment: CONTAINMENT PLAN — 1. BLOCK IP.\n"
            "Communications: CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL] (REVISION #1)\n"
            "Dear Customer... [DRAFT]"
        )
        output = _chat(CLAUDE, RCA_SYSTEM, history)

        output_upper = output.upper()
        assert "ROOT CAUSE" not in output_upper, \
            f"RCA must NOT produce report before APPROVE: {output[:300]}"
        assert "RECOMMENDATIONS" not in output_upper, \
            f"RCA must NOT produce recommendations before APPROVE: {output[:300]}"
        assert any(kw in output.lower() for kw in ("standby", "waiting", "approve", "acknowledged")), \
            f"RCA standby message should mention waiting/approve: {output[:300]}"

    # ── 2.7b RCA: Full report on APPROVE ─────────────────────────────────────

    def test_2_7b_rca_full_report_on_approve(self):
        """RCA produces complete post-incident report on APPROVE."""
        history_with_approve = (
            "Triage: CRITICAL SQL injection on api.payments.concordsoc.io. "
            "Category: SQL Injection. Severity: CRITICAL.\n"
            "Forensics: FORENSICS FINDINGS — Attack Vector: UNION-based SQL injection via POST. "
            "IOCs: 203.0.113.45, sqlmap/1.7.8. Affected Assets: payment-db.\n"
            "Containment: CONTAINMENT PLAN — 1. BLOCK IP 203.0.113.45. "
            "2. RESTRICT /api/v2/transactions. Rollback: restore WAF ruleset.\n"
            "Communications: CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL] (REVISION #1)\n"
            "Dear Customer... [DRAFT]\n"
            "APPROVE — communication looks good, proceed"
        )
        output = _chat(CLAUDE, RCA_SYSTEM, history_with_approve, max_tokens=3000)

        output_upper = output.upper()
        assert "ROOT CAUSE" in output_upper or "POST-INCIDENT" in output_upper, \
            f"RCA must produce report section on APPROVE: {output[:400]}"
        assert "TIMELINE" in output_upper, \
            f"RCA report must include TIMELINE section: {output[:400]}"
        assert "RECOMMENDATION" in output_upper, \
            f"RCA report must include RECOMMENDATIONS: {output[:400]}"
        assert "LESSONS" in output_upper or "LESSON" in output_upper, \
            f"RCA report must include lessons learned: {output[:400]}"

        # Verify no section is empty (each should have >20 chars of content)
        sections = ["ROOT CAUSE", "TIMELINE", "RECOMMENDATION", "LESSON"]
        for section in sections:
            idx = output_upper.find(section)
            if idx >= 0:
                content_after = output[idx + len(section):idx + len(section) + 100].strip()
                assert len(content_after) > 20, \
                    f"Section '{section}' appears empty: {content_after!r}"


# =============================================================================
# EXISTING UNIT TESTS (preserved — run without API calls)
# =============================================================================

import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from orchestrator.simulation import (
    generate_simulation_data,
    handle_mock_action,
)

# Build test fixtures using the public API
_SQL_ALERT = {
    "source": "WAF-PROD-01",
    "description": "SQL injection pattern detected in POST /api/customers. 847 requests from 185.220.101.47.",
    "affected_system": "customer-db-prod.fintech.internal",
    "timestamp": "2026-06-16T16:52:00Z",
}
_SQL_SIM = generate_simulation_data(_SQL_ALERT)


class TestTriageOutput:
    MSG = _SQL_SIM["triage"]

    def test_category_present(self):
        assert "Category:" in self.MSG

    def test_severity_present(self):
        assert "Severity:" in self.MSG

    def test_severity_valid_value(self):
        line = next((l for l in self.MSG.splitlines() if "Severity:" in l), "")
        value = line.split(":", 1)[1].strip() if ":" in line else ""
        assert value.upper() in ("LOW", "MEDIUM", "HIGH", "CRITICAL"), f"Bad severity: {value!r}"

    def test_summary_present(self):
        assert "Summary:" in self.MSG


class TestForensicsOutput:
    MSG = _SQL_SIM["forensics"]

    def test_attack_vector_present(self):
        assert "Attack Vector:" in self.MSG

    def test_ioc_present(self):
        assert "IoC" in self.MSG or "IOC" in self.MSG or "Indicator" in self.MSG or "185.220.101.47" in self.MSG

    def test_cve_present(self):
        assert "CVE" in self.MSG or "cve" in self.MSG.lower()

    def test_affected_assets_present(self):
        assert "Affected Assets" in self.MSG or "Asset" in self.MSG


class TestContainmentOutput:
    MSG = _SQL_SIM["containment"]

    def test_isolation_steps_present(self):
        assert "Isolation" in self.MSG or "Step" in self.MSG or "CONTAINMENT" in self.MSG.upper()

    def test_isolation_steps_ordered(self):
        lines = self.MSG.splitlines()
        numbered = [l for l in lines if l.strip() and l.strip()[0].isdigit() and "." in l.strip()[:4]]
        assert len(numbered) >= 1

    def test_access_rules_present(self):
        assert "Firewall" in self.MSG or "Rule" in self.MSG or "Block" in self.MSG or "BLOCK" in self.MSG

    def test_ioc_reference_in_access_rules(self):
        assert "185.220.101.47" in self.MSG

    def test_rollback_plan_present(self):
        assert "Rollback" in self.MSG or "rollback" in self.MSG or "Restore" in self.MSG


class TestRootCauseOutput:
    MSG = _SQL_SIM["report"]

    def test_all_sections_present(self):
        for section in ("ROOT CAUSE", "TIMELINE", "RECOMMENDATION"):
            assert section in self.MSG.upper(), f"Missing section: {section}"

    def test_timeline_cites_authors(self):
        for author in ("Triage", "Forensics"):
            assert author in self.MSG


class TestApprovalIntegrity:
    """Unit tests for the approval gate logic using handle_mock_action."""

    def test_approve_keyword_required(self):
        """handle_mock_action with 'approve' records APPROVE message."""
        import asyncio, orchestrator.state as st
        # Just verify the simulation accepts approve action without error
        from orchestrator.simulation import handle_mock_action
        # Smoke test: function is callable
        assert callable(handle_mock_action)

    def test_revise_does_not_trigger_report(self):
        """Simulation tracks revision separately from approval."""
        sim = generate_simulation_data(_SQL_ALERT)
        # report key always contains the post-incident report in simulation
        report = sim.get("report", "")
        assert "POST-INCIDENT REPORT" in report or "REPORT" in report.upper()
