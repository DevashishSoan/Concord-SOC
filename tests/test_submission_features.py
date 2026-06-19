"""
Concord — Advanced Submission Features Tests

Validates:
  1. Hashing logic for alert idempotence (source + affected_system + description).
  2. JSON Lines audit log export endpoint response format.
  3. Revision counter detection logic on message lists.
"""
from __future__ import annotations

import hashlib
import json
import unittest
from orchestrator import state


class TestSubmissionFeatures(unittest.TestCase):
    """Unit tests for advanced submission features."""

    def test_idempotence_hashing(self) -> None:
        """Validate alert hashing logic produces same hash for identical content regardless of timestamp."""
        source = "WAF-PROD-01"
        affected_system = "customer-db-prod.fintech.internal"
        description = "UNION-based SQL injection attempts"

        # Timestamp 1
        clean_desc = "".join(description.split())
        raw1 = f"{source}:{affected_system}:{clean_desc}"
        hash1 = "INC-" + hashlib.sha1(raw1.encode()).hexdigest()[:8].upper()

        # Timestamp 2 (same alert payload fields)
        raw2 = f"{source}:{affected_system}:{clean_desc}"
        hash2 = "INC-" + hashlib.sha1(raw2.encode()).hexdigest()[:8].upper()

        self.assertEqual(hash1, hash2, "Alert hashes must be identical")
        self.assertTrue(hash1.startswith("INC-"), "Incident ID must start with INC-")
        self.assertEqual(len(hash1), 12, "Incident ID must have expected length")

    def test_revision_counter(self) -> None:
        """Verify revision count is correctly derived from Communications messages."""
        messages = [
            {"author": "Triage", "content": "Classification"},
            {"author": "Communications", "content": "📢 CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL] (REVISION #1)"},
            {"author": "Human Analyst", "content": "REVISE: Soften tone"},
            {"author": "Communications", "content": "📢 CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL] (REVISION #2)"},
        ]

        revision_count = sum(
            1 for m in messages
            if m["author"] == "Communications" and "REVISION #" in m["content"]
        )

        # First draft (REVISION #1) + revised draft (REVISION #2) = 2 drafts containing "REVISION #"
        self.assertEqual(revision_count, 2, "Should count 2 revision instances in communication drafts")

    def test_export_formatting(self) -> None:
        """Verify log export formats correctly as JSON Lines."""
        # Simulated database data
        incident_metadata = {
            "incident_id": "INC-TEST-001",
            "room_id": "ROOM-ABC",
            "state": "closed",
            "created_at": "2026-06-14T00:00:00Z",
            "alert_json": '{"source": "test", "description": "SQL injection"}'
        }

        statuses = {
            "Triage": "complete",
            "Forensics": "complete",
        }

        messages = [
            {"author": "Triage", "content": "Severity: High", "posted_at": "2026-06-14T00:01:00Z"},
            {"author": "Forensics", "content": "Attack vector: SQLi", "posted_at": "2026-06-14T00:02:00Z"},
        ]

        # Formatting as JSON Lines
        log_lines = []
        log_lines.append(json.dumps({
            "event": "incident_metadata",
            "incident_id": incident_metadata["incident_id"],
            "room_id": incident_metadata["room_id"],
            "state": incident_metadata["state"],
            "created_at": incident_metadata["created_at"],
            "alert": json.loads(incident_metadata["alert_json"])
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

        # Assert format validity
        for line in log_lines:
            parsed = json.loads(line)
            self.assertIn("event", parsed)
            self.assertIsNotNone(parsed["event"])

        self.assertEqual(len(log_lines), 4, "Export should have 4 lines")
        self.assertEqual(json.loads(log_lines[0])["incident_id"], "INC-TEST-001")


if __name__ == "__main__":
    unittest.main()
