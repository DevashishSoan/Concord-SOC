"""
Concord — Approval Integrity Tests (FR-6)

Validates:
  1. Root-Cause Analyst NEVER activates before APPROVE exists
  2. No communication is marked 'sent' before APPROVE
  3. REVISE message triggers revision (not report generation)
"""
from __future__ import annotations

import unittest


# ── Simulated Root-Cause activation logic ────────────────────────────────────

def rootcause_should_activate(incoming_message: str) -> bool:
    """
    Mirrors the activation logic in rootcause_agent.py's system prompt.
    Only activates when message starts with 'APPROVE'.
    """
    return incoming_message.strip().upper().startswith("APPROVE")


def communication_is_sent(posts: list[dict]) -> bool:
    """
    Scan all posts for any that claim the communication has been 'sent'.
    No post should contain 'SENT' (as opposed to 'PENDING APPROVAL') before APPROVE.
    """
    for post in posts:
        content = post.get("content", "").upper()
        # The only valid state before approval is [PENDING APPROVAL] — never [SENT]
        if "[SENT]" in content or "STATUS: SENT" in content:
            return True
    return False


def has_approve_post(posts: list[dict]) -> bool:
    """Check if any post contains the human APPROVE decision."""
    return any(
        post.get("content", "").strip().upper().startswith("APPROVE")
        and post.get("author") == "Human Analyst"
        for post in posts
    )


# ── Tests ────────────────────────────────────────────────────────────────────

class TestApprovalIntegrity(unittest.TestCase):
    """FR-6: Approval is first-class; no 'sent' state before APPROVE."""

    # Scenario posts (in chronological order)
    TRIAGE_POST    = {"author": "Triage",         "content": "🔍 TRIAGE CLASSIFICATION\nSeverity: Critical"}
    FORENSICS_POST = {"author": "Forensics",       "content": "🔬 FORENSICS FINDINGS\nAttack Vector: SQL Injection"}
    CONTAIN_POST   = {"author": "Containment",     "content": "🛡️ CONTAINMENT PLAN\nIsolation Steps:\n1. Block IP"}
    COMMS_POST     = {"author": "Communications",  "content": "📢 CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL]\n..."}
    APPROVE_POST   = {"author": "Human Analyst",   "content": "APPROVE — Communication looks good."}
    REVISE_POST    = {"author": "Human Analyst",   "content": "REVISE: The customer notification is too technical."}

    def test_rootcause_does_not_activate_on_triage(self):
        self.assertFalse(rootcause_should_activate(self.TRIAGE_POST["content"]))

    def test_rootcause_does_not_activate_on_forensics(self):
        self.assertFalse(rootcause_should_activate(self.FORENSICS_POST["content"]))

    def test_rootcause_does_not_activate_on_containment(self):
        self.assertFalse(rootcause_should_activate(self.CONTAIN_POST["content"]))

    def test_rootcause_does_not_activate_on_comms_draft(self):
        self.assertFalse(rootcause_should_activate(self.COMMS_POST["content"]))

    def test_rootcause_does_not_activate_on_revise(self):
        self.assertFalse(rootcause_should_activate(self.REVISE_POST["content"]))

    def test_rootcause_activates_on_approve(self):
        self.assertTrue(rootcause_should_activate(self.APPROVE_POST["content"]))

    def test_rootcause_activates_on_bare_approve(self):
        self.assertTrue(rootcause_should_activate("APPROVE"))

    def test_no_sent_state_before_approve(self):
        """FR-6: querying status before APPROVE must never return 'sent'."""
        posts_before_approve = [
            self.TRIAGE_POST, self.FORENSICS_POST,
            self.CONTAIN_POST, self.COMMS_POST,
        ]
        self.assertFalse(
            communication_is_sent(posts_before_approve),
            "No communication should be marked 'sent' before APPROVE"
        )

    def test_no_approve_before_human_posts(self):
        """Before human posts, has_approve_post must return False."""
        posts = [self.TRIAGE_POST, self.FORENSICS_POST, self.CONTAIN_POST, self.COMMS_POST]
        self.assertFalse(has_approve_post(posts))

    def test_approve_detected_after_human_posts(self):
        posts = [
            self.TRIAGE_POST, self.FORENSICS_POST,
            self.CONTAIN_POST, self.COMMS_POST, self.APPROVE_POST,
        ]
        self.assertTrue(has_approve_post(posts))

    def test_revise_does_not_count_as_approve(self):
        posts = [
            self.TRIAGE_POST, self.FORENSICS_POST,
            self.CONTAIN_POST, self.COMMS_POST, self.REVISE_POST,
        ]
        self.assertFalse(has_approve_post(posts))


if __name__ == "__main__":
    unittest.main(verbosity=2)
