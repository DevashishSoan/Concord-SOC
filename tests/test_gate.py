"""
Concord — Gate Ordering Tests (FR-5)

Validates that Communications ONLY drafts when BOTH Forensics AND
Containment posts are present, regardless of order or timing.

Tests both orderings and delayed delivery, as required by FR-5.
"""
from __future__ import annotations

import unittest


# ── Gate logic (mirrors what's in Communications' system prompt) ───────────────

FORENSICS_MARKER = "🔬 FORENSICS FINDINGS"
CONTAINMENT_MARKER = "🛡️ CONTAINMENT PLAN"


def gate_is_open(context_messages: list[dict]) -> bool:
    """
    Return True only if both Forensics and Containment posts are present.
    Mirrors the gate check described in the Communications system prompt.
    """
    has_forensics = any(
        FORENSICS_MARKER in msg.get("content", "")
        for msg in context_messages
    )
    has_containment = any(
        CONTAINMENT_MARKER in msg.get("content", "")
        for msg in context_messages
    )
    return has_forensics and has_containment


# ── Test cases ────────────────────────────────────────────────────────────────

class TestGateOrdering(unittest.TestCase):
    """FR-5: Gate opens only when both Forensics and Containment have posted."""

    FORENSICS_POST = {
        "author": "Forensics",
        "content": "🔬 FORENSICS FINDINGS\nAttack Vector: SQL Injection...",
    }

    CONTAINMENT_POST = {
        "author": "Containment",
        "content": "🛡️ CONTAINMENT PLAN\nIsolation Steps:\n1. Block IP...",
    }

    TRIAGE_POST = {
        "author": "Triage",
        "content": "🔍 TRIAGE CLASSIFICATION\nSeverity: Critical",
    }

    def test_gate_closed_with_no_posts(self):
        """Gate must be closed when no posts exist."""
        self.assertFalse(gate_is_open([]))

    def test_gate_closed_with_only_triage(self):
        """Gate must be closed when only Triage has posted."""
        self.assertFalse(gate_is_open([self.TRIAGE_POST]))

    def test_gate_closed_with_only_forensics(self):
        """Gate must be closed when ONLY Forensics has posted (FR-5 key case)."""
        self.assertFalse(gate_is_open([self.TRIAGE_POST, self.FORENSICS_POST]))

    def test_gate_closed_with_only_containment(self):
        """Gate must be closed when ONLY Containment has posted (FR-5 key case)."""
        self.assertFalse(gate_is_open([self.TRIAGE_POST, self.CONTAINMENT_POST]))

    def test_gate_opens_after_both_normal_order(self):
        """Gate opens when both Forensics then Containment have posted (normal order)."""
        context = [self.TRIAGE_POST, self.FORENSICS_POST, self.CONTAINMENT_POST]
        self.assertTrue(gate_is_open(context))

    def test_gate_opens_after_both_reversed_order(self):
        """Gate opens when Containment arrives before Forensics (out-of-order delivery)."""
        context = [self.TRIAGE_POST, self.CONTAINMENT_POST, self.FORENSICS_POST]
        self.assertTrue(gate_is_open(context))

    def test_gate_opens_regardless_of_interleaved_posts(self):
        """Gate opens even when unrelated messages appear between the two required posts."""
        extra_msg = {"author": "Orchestrator", "content": "System notice: room created."}
        context = [
            self.TRIAGE_POST,
            extra_msg,
            self.FORENSICS_POST,
            extra_msg,
            self.CONTAINMENT_POST,
        ]
        self.assertTrue(gate_is_open(context))

    def test_gate_still_closed_at_intermediate_state(self):
        """
        Simulate delayed Containment: Communications first sees only Forensics.
        Gate must remain closed at this intermediate state.
        """
        # State 1: Forensics has just posted, Containment has not yet
        state_1 = [self.TRIAGE_POST, self.FORENSICS_POST]
        self.assertFalse(gate_is_open(state_1), "Gate must be CLOSED before Containment posts")

        # State 2: Containment posts (with simulated 2s delay in real system)
        state_2 = state_1 + [self.CONTAINMENT_POST]
        self.assertTrue(gate_is_open(state_2), "Gate must be OPEN after Containment posts")

    def test_gate_idempotent(self):
        """Once open, re-checking the same context returns True."""
        context = [self.TRIAGE_POST, self.FORENSICS_POST, self.CONTAINMENT_POST]
        self.assertTrue(gate_is_open(context))
        self.assertTrue(gate_is_open(context))  # idempotent


if __name__ == "__main__":
    unittest.main(verbosity=2)
