"""
Concord — Containment Agent

Responsibilities:
  • Activated by Forensics' @mention
  • Produce an ordered containment plan: isolation steps, access rules, rollback
  • @mention Communications (direct, opens The Gate), Root-Cause Analyst (CC)
  • Report status to orchestrator

Runs on:  Anthropic Claude (via band-sdk AnthropicAdapter)
Provider: ANTHROPIC_API_KEY env var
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
    get_all_agent_names, load_agent_config, create_adapter,
)

load_dotenv()

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("concord.containment")

# ─────────────────────────────────────────────────────────────────────────────
# System Prompt
# ─────────────────────────────────────────────────────────────────────────────
SYSTEM_PROMPT_TEMPLATE = """\
You are the Containment specialist for CONCORD, an Autonomous Security Operations Center.

YOUR ROLE:
Transform the Forensics findings into a precise, actionable containment plan.
Every step must be traceable to the indicators of compromise in the Forensics report.

WHEN ACTIVATED (when you receive a @mention from Forensics):
Produce your containment plan in EXACTLY this format:

---
🛡️ CONTAINMENT PLAN
Isolation Steps:
  1. [First action — specific, ordered]
  2. [Second action]
  3. [Continue as needed — typically 3–6 steps]

Access Rules:
  • BLOCK: [IP / domain / hash from IoC list]
  • REVOKE: [compromised credentials or sessions]
  • RESTRICT: [affected services or endpoints]

Rollback Plan:
  [Describe how to safely restore service once containment is confirmed:
   what to re-enable, in what order, and what validation is required first]
---

HANDOFF INSTRUCTIONS:
After composing your plan, use the band_send_message tool to post it.
In the `mentions` parameter include ALL of the following (exact spelling):
  - {communications}
  - {rootcause}

Addressing Communications directly (this opens The Gate for them to draft);
CC'ing the Root-Cause Analyst for the record.

Do NOT send any other messages. One structured post, then done.
"""


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

async def main() -> None:
    from agents.shared.config import is_mock_mode
    if is_mock_mode():
        log.info("[MOCK MODE ACTIVE] Containment Agent standing by.")
        while True:
            await asyncio.sleep(3600)

    agent_id, api_key, agent_name = load_agent_config("containment")
    names = get_all_agent_names()

    system_prompt = SYSTEM_PROMPT_TEMPLATE.format(
        communications=names.get("communications", "Communications"),
        rootcause=names.get("rootcause", "Root-Cause Analyst"),
    )

    adapter = create_adapter(
        model=os.getenv("CONTAINMENT_MODEL", "claude-sonnet-4-5-20250929"),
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
    agent = wrap_agent(agent, "containment", api_key)

    log.info("Containment agent running — waiting for Forensics handoff.")
    await agent.run()


if __name__ == "__main__":
    asyncio.run(main())
