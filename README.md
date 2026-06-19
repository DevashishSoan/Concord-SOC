# Concord — Autonomous Security Operations Center

> An autonomous SOC coordinated entirely through Band.
> Built for the **Band of Agents Hackathon · lablab.ai · Track 3 — Regulated & High-Stakes Workflows**

---

## What It Does

Concord coordinates five specialist AI agents inside a single Band room to handle a security incident from first alert to post-incident report — in under three minutes, with zero hidden state and full human oversight.

```
ALERT → Triage → Forensics → Containment → [THE GATE] → Communications
                                                              ↓
                                                     Human Analyst (APPROVE)
                                                              ↓
                                                     Root-Cause Analyst
                                                              ↓
                                                        INCIDENT CLOSED
```

| Agent | Provider | Role |
|-------|----------|------|
| Triage | Anthropic (ANTHROPIC_API_KEY) | Severity classification |
| Forensics | **Featherless AI** (FEATHERLESS_API_KEY) | Technical investigation |
| Containment | Anthropic | Isolation plan |
| Communications | Anthropic | Customer notification draft |
| Root-Cause Analyst | Anthropic | Post-incident report |

---

## Quick Start

### 1. Prerequisites
- Python 3.10+
- A **Band account** at [app.band.ai](https://app.band.ai)
- Anthropic API key (for 4 agents)
- Featherless AI API key (for Forensics)

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure credentials

**Copy and fill in `.env`:**
```bash
copy .env.template .env
# Edit .env with your API keys
```

**Create five Band agents** at [app.band.ai/agents](https://app.band.ai/agents):
1. Name each agent exactly: `Triage`, `Forensics`, `Containment`, `Communications`, `Root-Cause Analyst`
2. Select **Remote Agent** type
3. Copy the UUID and API Key for each

**Copy and fill in `agent_config.yaml`:**
```bash
copy agent_config.yaml.template agent_config.yaml
# Edit with your 5 agent UUIDs and keys
```

### 4. Start Concord
```bash
python start_all.py
```

### 5. Fire the demo alert
```bash
python demo/run_demo.py
```

The dashboard opens at **http://localhost:8000/dashboard**

### 6. Approve the communication
When Communications posts its draft, open the Band room and post:
```
@Root-Cause Analyst APPROVE
```

---

## The Gate (FR-5)

Communications is the only agent whose activation depends on **two independent prior posts**. It reads its context and checks:
- ✓ `🔬 FORENSICS FINDINGS` exists
- ✓ `🛡️ CONTAINMENT PLAN` exists

Until both are present, it posts only a gate-status message. This is implemented entirely in the system prompt — no hidden polling, no external state.

---

## Run Tests

```bash
python -m pytest tests/ -v
```

The test suite runs without Band credentials and covers:
- Per-agent output structure validation (FR-2 through FR-7)
- Gate ordering (both orderings, delayed delivery)
- Approval integrity (no 'sent' state before APPROVE)

---

## Project Structure

```
concord-ai/
├── orchestrator/       FastAPI alert intake, room creation, dashboard API
├── agents/             Five Band agent processes
│   ├── shared/         Config loader, orchestrator reporter
│   ├── triage_agent.py
│   ├── forensics_agent.py    ← Featherless AI
│   ├── containment_agent.py
│   ├── communications_agent.py ← The Gate
│   └── rootcause_agent.py
├── dashboard/          Live observer UI (FR-8, FR-9)
├── demo/               Synthetic SQL injection alert + runner
├── tests/              Unit tests for all requirements
└── start_all.py        Launch everything with one command
```

---

## Hackathon Submission

**Track:** Band of Agents · Track 3 — Regulated & High-Stakes Workflows  
**Partners:** Band (coordination layer) · Featherless AI (Forensics agent) · Anthropic (AI/ML API for 4 agents)

> "Remove the coordination layer, and the operation does not slow down — it stops."
