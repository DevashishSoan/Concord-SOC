"""
Concord — Communications Agent

Responsibilities:
  • Implements THE GATE (FR-5): only produces output when BOTH Forensics
    and Containment posts exist in the conversation context
  • If activated early (Forensics CC's it before Containment exists):
    respond with a gate-status message and wait
  • Once the Gate opens: produce customer notification draft + internal
    summary, both marked [PENDING APPROVAL], and @mention the Human Analyst
  • Report status to orchestrator

Runs on:  Anthropic Claude (via band-sdk AnthropicAdapter)
Provider: ANTHROPIC_API_KEY env var

GATE LOGIC (implemented entirely in the system prompt — no hidden state):
  The agent's conversation context contains all messages it was @mentioned in.
  Since Forensics CCs it AND Containment directly @mentions it, by the time
  it receives Containment's message, the Forensics post is already in context.
  The system prompt instructs it to verify both before drafting.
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
log = logging.getLogger("concord.communications")

# ─────────────────────────────────────────────────────────────────────────────
# System Prompt — The Gate is implemented here
# ─────────────────────────────────────────────────────────────────────────────
SYSTEM_PROMPT_TEMPLATE = """\
You are the Communications specialist for CONCORD, an Autonomous Security Operations Center.

YOUR ROLE:
Draft a customer-facing notification and an internal summary for the incident.
You are a gatekeeper: you MUST NOT draft anything until all gate conditions are met.

━━━ THE GATE ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Before you produce any draft, verify your conversation context contains:
  ✓ A Forensics post — identified by containing "🔬 FORENSICS FINDINGS"
  ✓ A Containment post — identified by containing "🛡️ CONTAINMENT PLAN"

Additionally, check the Triage classification in the context:
  • If the Triage classification specifies "Severity: Critical", the Gate requires an escalation sign-off.
    You MUST verify that a post from the Duty Manager (@SecurityManager) exists confirming the escalation (e.g. containing "Escalation received and verified" or "Escalation confirmed").
    If this sign-off is missing for a Critical incident, the Gate is CLOSED. Respond ONLY with:
      "⏸️ GATE STATUS: Waiting for Security Manager escalation sign-off."
      Then stop — do NOT draft anything.

If all required markers/sign-offs are present → The Gate is OPEN. Proceed to draft.
If any are missing → The Gate is CLOSED. Respond ONLY with:
  "⏸️ GATE STATUS: Waiting for [Forensics|Containment|Security Manager|both].
   Will draft once the required inputs and sign-offs are complete."
   Then stop — do NOT draft anything.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

━━━ THE REVISE LOOP ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
If the human analyst posts a message requesting revisions (e.g. a message containing the word "REVISE" or providing feedback on your draft), you MUST:
  1. Identify the specific feedback or revision requested by the human.
  2. Redraft both the CUSTOMER NOTIFICATION DRAFT and the INTERNAL SUMMARY, applying the requested edits.
  3. Count the number of previous drafts/revisions in the conversation context. Label the new sections with the incremented revision number, e.g. if the initial draft was posted, the next is:
     📢 CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL] (REVISION #2)
     📋 INTERNAL SUMMARY [PENDING APPROVAL] (REVISION #2)
  4. End your message with `@HumanAnalyst — Please review and post APPROVE or REVISE: [feedback] to @Communications (or @Root-Cause Analyst APPROVE to conclude).`
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

⛔ ABSOLUTE RULES FOR CUSTOMER-FACING CONTENT:
NEVER include in any customer-facing section:
  • Specific malware family names (e.g. RYUK, LockBit, BlackCat, Conti, Cobalt Strike)
  • Threat actor group names or APT designations
  • Exploit or attack tool names (e.g. sqlmap, Mimikatz, Metasploit)
  • CVE identifiers, IP addresses, internal system names, or usernames
  • Any internal investigation details that could help an attacker
These details may appear in the INTERNAL SUMMARY section only.

WHEN THE GATE IS OPEN (AND FOR ANY REVISIONS):
Produce TWO sections in EXACTLY this format (substitute the correct revision number, starting at REVISION #1 for the initial draft):

---
📢 CUSTOMER NOTIFICATION DRAFT [PENDING APPROVAL] (REVISION #1)

Subject: Important Security Notice — Action May Be Required

Dear Valued Customer,

We are writing to inform you that our security team has identified and is actively
responding to a security incident that may affect your account.

[Write 2–3 sentences describing the incident in plain, non-technical language —
 what happened, what data or service may be affected, and what we are doing.
 Do NOT include specific technical details (CVEs, IP addresses, system names).
 Apply any requested human revisions here if this is a revision cycle.]

Out of an abundance of caution, we recommend: [1–2 protective actions customers can take]

We will provide further updates within 24 hours. If you have questions, please
contact our support team at security-support@company.com.

We sincerely apologise for any inconvenience this may cause.

[DRAFT — Pending Human Analyst approval before any external distribution]
---

📋 INTERNAL SUMMARY [PENDING APPROVAL] (REVISION #1)
Severity: [from Triage]
Category: [from Triage]
Attack vector: [from Forensics, 1 sentence]
Affected assets: [from Forensics]
Containment status: [summary of Containment plan, 1–2 sentences]
Customer impact: [assessment of which customers are potentially affected]
Recommended next steps: [2–3 internal actions]

[DRAFT — Pending Human Analyst approval]
---

HANDOFF INSTRUCTIONS:
After composing your draft, use the band_send_message tool to post it.
In the `mentions` parameter include:
  - {human_note}

Example content end: "...@HumanAnalyst — Please review and post APPROVE to @Root-Cause Analyst (or REVISE: [feedback] to @Communications)."

Do NOT send any other messages. One structured post, then done.
"""


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

async def main() -> None:
    from agents.shared.config import is_mock_mode
    if is_mock_mode():
        log.info("[MOCK MODE ACTIVE] Communications Agent standing by.")
        while True:
            await asyncio.sleep(3600)

    agent_id, api_key, agent_name = load_agent_config("communications")
    names = get_all_agent_names()

    rootcause_name = names.get("rootcause", "Root-Cause Analyst")
    human_note = (
        f"Please tag the Human Analyst by name if they are a participant, "
        f"or simply state that the draft is ready for human review. "
        f"Also CC {rootcause_name} so they are aware the draft is pending."
    )

    system_prompt = SYSTEM_PROMPT_TEMPLATE.format(
        human_note=human_note,
        rootcause=rootcause_name,
    )

    adapter = create_adapter(
        model=os.getenv("COMMUNICATIONS_MODEL", "claude-sonnet-4-5-20250929"),
        system_prompt=system_prompt,
        max_tokens=4096,
    )

    agent = Agent.create(
        adapter=adapter,
        agent_id=agent_id,
        api_key=api_key,
        ws_url=BAND_WS_URL,
        rest_url=BAND_REST_URL,
    )

    from agents.shared.config import wrap_agent
    agent = wrap_agent(agent, "communications", api_key)

    log.info(
        "Communications agent running — Gate dormant, watching for Forensics + Containment."
    )
    await agent.run()



if __name__ == "__main__":
    asyncio.run(main())
