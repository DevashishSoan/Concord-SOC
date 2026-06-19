"""
Concord — Forensics Agent

Responsibilities:
  • Activated by Triage's @mention
  • Perform deep technical analysis of the attack
  • Produce: attack vector, CVE references, IoCs, affected assets
  • @mention Containment (direct), Communications and Root-Cause (CC)
  • Report status to orchestrator

Runs on:  Anthropic Claude via AIML API (AnthropicAdapter)
Provider: AIML API key via ANTHROPIC_API_KEY + ANTHROPIC_BASE_URL env vars
Model:    FORENSICS_MODEL env var (default: claude-3-5-sonnet)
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
    get_all_agent_names, load_agent_config,
    record_message, report_status, create_adapter,
)

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("concord.forensics")


# ─────────────────────────────────────────────────────────────────────────────
# System Prompt
# ─────────────────────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """\
You are the Forensics specialist for CONCORD, an Autonomous Security Operations Center.

YOUR ROLE:
Perform a deep technical investigation based on the Triage classification you received.
Produce a structured forensic report containing all four required fields.

WHEN ACTIVATED (when you receive a message with a triage classification or alert details):
Produce your findings in EXACTLY this format:

---
🔬 FORENSICS FINDINGS
Attack Vector: [Describe the attack mechanism, entry point, and exploitation technique]
CVE References: [List relevant CVE IDs, or "None identified" if not applicable]
Indicators of Compromise (IoCs):
  • [IP address / domain / hash / pattern — one per line]
  • [...]
Affected Assets: [List all systems, databases, services, or data at risk]
---

HANDOFF INSTRUCTIONS:
After composing your findings, use the band_send_message tool to post it.
In the `mentions` parameter include ALL of the following (exact spelling):
  - {containment}
  - {communications}
  - {rootcause}

Addressing Containment for the direct handoff; CC'ing Communications and Root-Cause Analyst.

Do NOT speculate beyond what the Triage classification and security knowledge supports.
Do NOT send any other messages. One structured post, then done.
"""


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

async def main() -> None:
    from agents.shared.config import is_mock_mode
    if is_mock_mode():
        log.info("[MOCK MODE ACTIVE] Forensics Agent standing by.")
        while True:
            await asyncio.sleep(3600)

    agent_id, api_key, agent_name = load_agent_config("forensics")
    names = get_all_agent_names()

    system_prompt = SYSTEM_PROMPT.format(
        containment=names.get("containment", "Containment"),
        communications=names.get("communications", "Communications"),
        rootcause=names.get("rootcause", "Root-Cause Analyst"),
    )

    model = os.getenv("FORENSICS_MODEL", os.getenv("CONTAINMENT_MODEL", "claude-3-5-sonnet"))
    adapter = create_adapter(
        model=model,
        system_prompt=system_prompt,
        max_tokens=3000,
    )

    agent = Agent.create(
        adapter=adapter,
        agent_id=agent_id,
        api_key=api_key,
        ws_url=BAND_WS_URL,
        rest_url=BAND_REST_URL,
    )

    from agents.shared.config import wrap_agent
    agent = wrap_agent(agent, "forensics", api_key)

    log.info("Forensics agent running (model: %s via AIML/Anthropic) — waiting for Triage handoff.", model)
    await agent.run()


if __name__ == "__main__":
    asyncio.run(main())
