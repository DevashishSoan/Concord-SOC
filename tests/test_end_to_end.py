"""
Concord — End-to-End Integration Tests

These tests require:
  - Running Band agents (all five)
  - Running orchestrator
  - Valid credentials in agent_config.yaml and .env

They are skipped automatically when credentials aren't present.

To run a full end-to-end test:
    python -m pytest tests/test_end_to_end.py -v -s
"""
from __future__ import annotations

import json
import os
import time
import unittest
from pathlib import Path

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False


ORCHESTRATOR_URL = f"http://127.0.0.1:{os.getenv('ORCHESTRATOR_PORT', '8000')}"
AGENT_CONFIG_PATH = Path("agent_config.yaml")


def has_credentials() -> bool:
    return AGENT_CONFIG_PATH.exists() and "YOUR-" not in AGENT_CONFIG_PATH.read_text(encoding="utf-8")


def has_orchestrator() -> bool:
    if not HAS_HTTPX:
        return False
    try:
        httpx.get(f"{ORCHESTRATOR_URL}/health", timeout=2)
        return True
    except Exception:
        return False


@unittest.skipUnless(HAS_HTTPX and has_credentials() and has_orchestrator(),
                     "Requires running Concord stack + valid credentials")
class TestEndToEnd(unittest.TestCase):
    """
    Full end-to-end test: fires an alert and confirms the correct sequence
    of agent posts appears in the orchestrator's message feed.
    Run three times to confirm repeatability.
    """

    ALERT = {
        "source": "WAF-TEST-01",
        "description": "E2E test: Simulated SQL injection alert. Ignore.",
        "affected_system": "test-db.internal",
        "timestamp": "2026-06-14T00:00:00Z",
    }

    def _fire_alert_and_wait(self, incident_suffix: str) -> tuple[str, list]:
        unique_id = f"INC-E2E-{incident_suffix}-{int(time.time())}"
        alert = {**self.ALERT, "incident_id": unique_id}
        res = httpx.post(f"{ORCHESTRATOR_URL}/alert", json=alert, timeout=30)
        self.assertEqual(res.status_code, 202)
        incident_id = res.json()["incident_id"]

        # Poll for up to 300 seconds for the Containment post to appear
        deadline = time.time() + 300
        while time.time() < deadline:
            time.sleep(5)
            msgs_res = httpx.get(
                f"{ORCHESTRATOR_URL}/api/incident/{incident_id}/messages",
                timeout=10,
            )
            msgs = msgs_res.json()
            authors = [m["author"] for m in msgs]
            if "Containment" in authors:
                return incident_id, msgs

        return incident_id, []

    def _assert_sequence(self, messages: list) -> None:
        authors = [m["author"] for m in messages]
        self.assertIn("Triage", authors, "Triage must post")
        self.assertIn("Forensics", authors, "Forensics must post")
        self.assertIn("Containment", authors, "Containment must post")

        # Verify ordering: Triage before Forensics before Containment
        triage_idx = next(i for i, m in enumerate(messages) if m["author"] == "Triage")
        forensics_idx = next(i for i, m in enumerate(messages) if m["author"] == "Forensics")
        containment_idx = next(i for i, m in enumerate(messages) if m["author"] == "Containment")
        self.assertLess(triage_idx, forensics_idx, "Triage must post before Forensics")
        self.assertLess(forensics_idx, containment_idx, "Forensics must post before Containment")

    def test_full_sequence_run_1(self):
        incident_id, msgs = self._fire_alert_and_wait("001")
        self.assertGreater(len(msgs), 0, "No messages received within 120s")
        self._assert_sequence(msgs)

    def test_full_sequence_run_2(self):
        incident_id, msgs = self._fire_alert_and_wait("002")
        self.assertGreater(len(msgs), 0, "No messages received within 120s")
        self._assert_sequence(msgs)

    def test_full_sequence_run_3(self):
        incident_id, msgs = self._fire_alert_and_wait("003")
        self.assertGreater(len(msgs), 0, "No messages received within 120s")
        self._assert_sequence(msgs)

    def test_idempotence_same_alert_twice(self):
        """Submitting the same alert twice should not create a second room."""
        alert = {**self.ALERT, "incident_id": "INC-IDEM-001"}
        res1 = httpx.post(f"{ORCHESTRATOR_URL}/alert", json=alert, timeout=30)
        res2 = httpx.post(f"{ORCHESTRATOR_URL}/alert", json=alert, timeout=30)
        self.assertEqual(res1.json()["incident_id"], res2.json()["incident_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
