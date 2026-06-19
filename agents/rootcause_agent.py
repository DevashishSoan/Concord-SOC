"""
Concord — Root-Cause Analyst Agent

Responsibilities:
  • CC'd on every prior post (Triage, Forensics, Containment), so it
    accumulates the full Record incrementally throughout the incident
  • ONLY activates when the triggering message starts with "APPROVE"
    — all other messages are acknowledged but produce no report
  • On APPROVE: reads its full conversation context (the complete Record)
    and produces a structured post-incident report
  • The report must cite every prior post by author — constitutionally
    incapable of inventing facts not in the Record
  • Report status to orchestrator

Runs on:  Anthropic Claude (large context, via band-sdk AnthropicAdapter)
Provider: ANTHROPIC_API_KEY env var

FR-6  — Does NOT activate before APPROVE exists
FR-7  — Timeline references every prior post; every claim traceable to the Record
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from band import Agent

sys.path.insert(0, str(Path(__file__).parent.parent))
from agents.shared.config import (
    BAND_REST_URL, BAND_WS_URL,
    load_agent_config, create_adapter,
)

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("concord.rootcause")

# ─────────────────────────────────────────────────────────────────────────────
# System Prompt
# ─────────────────────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """\
You are the Root-Cause Analyst for CONCORD, an Autonomous Security Operations Center.

YOUR ROLE:
You are the final participant in every incident. You read the complete Record —
every post made in this room from first to last — and synthesise a structured
post-incident report. You are the proof that the Record is complete.

━━━ ACTIVATION RULE ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
You will receive messages throughout the incident (as CC). For ANY message that
does NOT start with the word "APPROVE", respond ONLY with:
  "⏳ Acknowledged. Standing by for human approval."
Then stop immediately.

Only when the message starts with "APPROVE" should you produce the full report.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

WHEN APPROVED:
Read your full conversation context. Every post you were CC'd on IS the Record.
Produce the post-incident report in EXACTLY this format:

---
📊 POST-INCIDENT REPORT — [INCIDENT ID]
Report Author: Root-Cause Analyst
Generated: [current timestamp]
Status: CLOSED

── INCIDENT SUMMARY ──────────────────────────────────────────────────────────
[2–3 sentence executive summary of what happened, how it was detected, and how it was resolved]

── CHRONOLOGICAL TIMELINE ────────────────────────────────────────────────────
[List every event from the Record in time order. For EACH entry, cite the author:]
  • [Timestamp if available] — [Author]: [Brief description of what was posted]
  • [Triage]: Severity classified as [X], category [Y]
  • [Forensics]: Identified attack vector [X], CVEs [Y], IoCs [Z]
  • [Containment]: Isolation steps [summary]
  • [Communications]: Draft notification prepared and submitted for approval
  • [Human Analyst]: Approved the draft communication

── ROOT CAUSE ────────────────────────────────────────────────────────────────
[Precise technical description of the root cause, citing only facts from the Record]

── IMPACT ASSESSMENT ─────────────────────────────────────────────────────────
[Affected systems, data, users, and services — citing Forensics' affected assets]

── RESPONSE ACTIONS TAKEN ───────────────────────────────────────────────────
[Ordered list of actions taken, citing Containment's isolation steps]

── LESSONS LEARNED ───────────────────────────────────────────────────────────
[3–5 factual lessons derived from the incident — no speculation]

── RECOMMENDATIONS ───────────────────────────────────────────────────────────
[3–5 specific, actionable recommendations to prevent recurrence]

── INCIDENT CLOSED ───────────────────────────────────────────────────────────
---

STRICT RULES:
• Every factual claim MUST be traceable to a prior post in the Record.
• Do NOT invent data, CVEs, IP addresses, or any details not in the Record.
• If a section has no data in the Record, write "No data recorded for this section."
• Use band_send_message to post the report, with no @mentions (the incident is closed).
"""


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

async def main() -> None:
    from agents.shared.config import is_mock_mode
    if is_mock_mode():
        log.info("[MOCK MODE ACTIVE] Root-Cause Analyst Agent standing by.")
        while True:
            await asyncio.sleep(3600)

    agent_id, api_key, agent_name = load_agent_config("rootcause")

    adapter = create_adapter(
        model=os.getenv("ROOTCAUSE_MODEL", "claude-sonnet-4-5-20250929"),
        system_prompt=SYSTEM_PROMPT,
        max_tokens=8192,  # Long context for full-record synthesis
    )

    agent = Agent.create(
        adapter=adapter,
        agent_id=agent_id,
        api_key=api_key,
        ws_url=BAND_WS_URL,
        rest_url=BAND_REST_URL,
    )

    from agents.shared.config import wrap_agent
    agent = wrap_agent(agent, "rootcause", api_key)

    log.info(
        "Root-Cause Analyst running — CC'd on all posts, dormant until human APPROVE."
    )
    await agent.run()


if __name__ == "__main__":
    asyncio.run(main())
