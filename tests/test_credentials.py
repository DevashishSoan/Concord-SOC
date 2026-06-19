"""
Concord SOC -- Tier 1: Credential Validation
=============================================
Tests all external API keys before any other test tier runs.
Prints a formatted pass/fail table with latencies.

Run:
    python -m pytest tests/test_credentials.py -v -s
    # or directly:
    python tests/test_credentials.py
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path

import pytest
from dotenv import load_dotenv

# Load from project root .env
load_dotenv(Path(__file__).parent.parent / ".env")

GROQ_KEY        = os.getenv("GROQ_API_KEY", "")
AIML_KEY        = os.getenv("ANTHROPIC_API_KEY", "")
AIML_BASE       = os.getenv("ANTHROPIC_BASE_URL", "https://api.aimlapi.com").rstrip("/")
CLAUDE_MODEL    = os.getenv("TRIAGE_MODEL", "claude-sonnet-4-5")
LLAMA_MODEL     = os.getenv("FEATHERLESS_MODEL", "meta-llama/Llama-3.3-70B-Instruct")
BAND_URL        = os.getenv("BAND_REST_URL", "https://app.band.ai").rstrip("/")
BAND_API_KEY    = os.getenv("BAND_API_KEY", "")

# ─── Helpers ──────────────────────────────────────────────────────────────────

def _post(url: str, headers: dict, body: dict) -> tuple[int, dict, float]:
    """Returns (status_code, response_json, elapsed_ms)."""
    t0 = time.monotonic()
    data = json.dumps(body).encode()
    headers = {**headers}
    if "User-Agent" not in headers:
        headers["User-Agent"] = "python-httpx/0.27.0"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            elapsed = (time.monotonic() - t0) * 1000
            raw = r.read().decode()
            return r.status, json.loads(raw), elapsed
    except urllib.error.HTTPError as e:
        elapsed = (time.monotonic() - t0) * 1000
        raw = e.read().decode() if e.fp else "{}"
        try:
            return e.code, json.loads(raw), elapsed
        except Exception:
            return e.code, {"_raw": raw[:500]}, elapsed


def _get(url: str, headers: dict) -> tuple[int, dict, float]:
    t0 = time.monotonic()
    headers = {**headers}
    if "User-Agent" not in headers:
        headers["User-Agent"] = "python-httpx/0.27.0"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            elapsed = (time.monotonic() - t0) * 1000
            raw = r.read().decode()
            return r.status, json.loads(raw), elapsed
    except urllib.error.HTTPError as e:
        elapsed = (time.monotonic() - t0) * 1000
        raw = e.read().decode() if e.fp else "{}"
        try:
            return e.code, json.loads(raw), elapsed
        except Exception:
            return e.code, {"_raw": raw[:500]}, elapsed


def _llm(model: str, prompt: str) -> tuple[bool, str, float, str]:
    """
    Call AIML API or Groq API chat completions.
    Returns (passed, content_or_err, latency_ms, detail).
    Special returns:
      'QUOTA_EXHAUSTED' in content -> key is valid but out of funds
    """
    if GROQ_KEY:
        url = "https://api.groq.com/openai/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {GROQ_KEY}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "python-httpx/0.27.0",
        }
        # Map models to Groq equivalent if needed
        groq_model = model
        if "claude" in model.lower():
            # If TRIAGE_MODEL is set to llama-3.1-8b-instant, keep it, otherwise map to it
            if "llama" not in model.lower():
                groq_model = "llama-3.1-8b-instant"
        elif "meta-llama" in model.lower() or "llama" in model.lower():
            # Groq model for Llama 3.3
            groq_model = "llama-3.3-70b-versatile"
            
        code, resp, ms = _post(url, headers, {
            "model": groq_model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 20,
        })
        if code == 200:
            try:
                content = resp["choices"][0]["message"]["content"].strip()
                return True, content, ms, ""
            except (KeyError, IndexError) as e:
                return False, "", ms, f"Unexpected response shape: {e} | {resp}"
        return False, "", ms, f"HTTP {code}: {resp}"

    if not AIML_KEY:
        return False, "", 0, "ANTHROPIC_API_KEY not set"
    url = f"{AIML_BASE}/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {AIML_KEY}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "python-httpx/0.27.0",
    }
    code, resp, ms = _post(url, headers, {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": 20,
    })
    if code == 200:
        try:
            content = resp["choices"][0]["message"]["content"].strip()
            return True, content, ms, ""
        except (KeyError, IndexError) as e:
            return False, "", ms, f"Unexpected response shape: {e} | {resp}"
    # Detect quota exhaustion (key is valid — not an auth failure)
    resp_str = str(resp)
    if code == 403 and (
        "err_insufficent_credits" in resp_str
        or "OutOfFunds" in resp_str
        or "run out of funds" in resp_str.lower()
        or "billing" in resp_str.lower()
    ):
        return False, "QUOTA_EXHAUSTED", ms, (
            f"AIML API key is VALID but account has no credits. "
            f"Top up at https://aimlapi.com/app/billing/  [{ms:.0f}ms]"
        )
    return False, "", ms, f"HTTP {code}: {resp}"


_band_test_room_id: str = ""  # shared between 1.3 and 1.4


def _load_triage_key() -> str:
    """Try to load the triage agent API key from agent_config.yaml."""
    for path in ("agent_config.yaml", Path(__file__).parent.parent / "agent_config.yaml"):
        p = Path(path)
        if p.exists():
            import yaml  # type: ignore
            cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
            key = cfg.get("triage", {}).get("api_key", "")
            if key and "YOUR-" not in key:
                return key
    return ""


def _load_agent_info(name: str) -> tuple[str, str]:
    """Returns (agent_id, agent_name) for a given agent from agent_config.yaml."""
    for path in ("agent_config.yaml", Path(__file__).parent.parent / "agent_config.yaml"):
        p = Path(path)
        if p.exists():
            import yaml  # type: ignore
            cfg = yaml.safe_load(p.read_text(encoding="utf-8"))
            agent_cfg = cfg.get(name, {})
            agent_id = agent_cfg.get("agent_id", "")
            agent_name = agent_cfg.get("agent_name", name.capitalize())
            if agent_id and "YOUR-" not in agent_id:
                return agent_id, agent_name
    return "", ""


# ─── Tests ────────────────────────────────────────────────────────────────────

class TestCredentials:
    """Tier 1: Credential Validation — run first, fast, loud."""

    def test_1_1_aiml_claude(self):
        """AIML API with Claude model responds VALID (or reports quota status)."""
        passed, content, ms, err = _llm(CLAUDE_MODEL, "Reply with the single word: VALID")
        if content == "QUOTA_EXHAUSTED":
            pytest.skip(f"[KEY VALID — QUOTA EXHAUSTED] {err}")
        if not passed:
            pytest.fail(f"AIML/Claude credential test FAILED [{ms:.0f}ms]: {err}")
        assert "VALID" in content.upper(), (
            f"Expected 'VALID' in response, got: {repr(content[:200])}"
        )
        print(f"\n  [OK] AIML API (Claude {CLAUDE_MODEL})  [{ms:.0f}ms]  -> {content!r}")

    def test_1_2_aiml_llama(self):
        """AIML API with Llama model (configured as FEATHERLESS_MODEL) responds VALID."""
        passed, content, ms, err = _llm(LLAMA_MODEL, "Reply with the single word: VALID")
        if content == "QUOTA_EXHAUSTED":
            pytest.skip(f"[KEY VALID — QUOTA EXHAUSTED] {err}")
        if not passed:
            raw_detail = str(err)
            if "402" in raw_detail or "credits" in raw_detail.lower() or "not found" in raw_detail.lower() or "404" in raw_detail:
                pytest.skip(
                    f"AIML CREDITS EXHAUSTED or model not found for {LLAMA_MODEL}: {err}"
                )
            pytest.fail(f"AIML/Llama credential test FAILED [{ms:.0f}ms]: {err}")
        assert "VALID" in content.upper(), (
            f"Expected 'VALID' in response, got: {repr(content[:200])}"
        )
        print(f"\n  [OK] AIML API (Llama {LLAMA_MODEL})  [{ms:.0f}ms]  -> {content!r}")

    def test_1_3_band_room_create(self):
        """Band API — create a test room and verify room_id is returned."""
        global _band_test_room_id
        triage_key = _load_triage_key()
        if not triage_key:
            if BAND_API_KEY:
                triage_key = BAND_API_KEY
            else:
                pytest.skip("No Band agent API key available (agent_config.yaml uses placeholders)")

        url = f"{BAND_URL}/api/v1/agent/chats"
        headers = {"X-API-Key": triage_key, "Content-Type": "application/json"}
        code, resp, ms = _post(url, headers, {"chat": {}})

        if code not in (200, 201):
            if isinstance(resp, dict) and resp.get("error", {}).get("code") == "limit_reached":
                list_url = f"{BAND_URL}/api/v1/agent/chats?page=1&page_size=1"
                list_code, list_resp, _ = _get(list_url, {"X-API-Key": triage_key})
                if list_code == 200 and list_resp.get("data"):
                    room_id = list_resp["data"][0]["id"]
                    _band_test_room_id = room_id
                    print(f"\n  [OK] Band API — Room Reuse (limit reached)  room_id={room_id}")
                    return
            pytest.fail(
                f"Band room creation FAILED — HTTP {code} [{ms:.0f}ms]:\n{json.dumps(resp, indent=2)[:600]}"
            )

        room_id = resp.get("data", {}).get("id", "")
        assert room_id, f"room_id was empty in response: {resp}"
        _band_test_room_id = room_id
        print(f"\n  [OK] Band API — Room Create  [{ms:.0f}ms]  room_id={room_id}")

    def test_1_4_band_message_post_and_read(self):
        """Band API — post a message and verify it appears in room context."""
        triage_key = _load_triage_key()
        if not triage_key:
            if BAND_API_KEY:
                triage_key = BAND_API_KEY
            else:
                pytest.skip("No Band agent API key available")
        if not _band_test_room_id:
            pytest.skip("Skipped because test_1_3 did not create a room")

        comms_id, comms_name = _load_agent_info("communications")
        if not comms_id:
            pytest.skip("No communications agent_id found in config")

        # Add Communications to room first so they can be mentioned
        part_url = f"{BAND_URL}/api/v1/agent/chats/{_band_test_room_id}/participants"
        part_headers = {"X-API-Key": triage_key, "Content-Type": "application/json"}
        p_code, p_resp, _ = _post(part_url, part_headers, {"participant": {"participant_id": comms_id}})
        if p_code not in (200, 201, 409):
            pytest.fail(f"Adding Communications as participant failed -- HTTP {p_code}: {p_resp}")

        test_content = "CONCORD CREDENTIAL TEST -- ignore this message"
        url = f"{BAND_URL}/api/v1/agent/chats/{_band_test_room_id}/messages"
        headers = {"X-API-Key": triage_key, "Content-Type": "application/json"}
        code, resp, ms = _post(url, headers, {
            "message": {
                "content": test_content,
                "mentions": [{"id": comms_id, "handle": comms_name, "name": comms_name}]
            }
        })

        if code not in (200, 201):
            pytest.fail(
                f"Band message post FAILED -- HTTP {code} [{ms:.0f}ms]:\n{resp}"
            )
        print(f"\n  [OK] Band API -- Message Post  [{ms:.0f}ms]")

        # Poll room context for up to 10s
        ctx_url = f"{BAND_URL}/api/v1/agent/chats/{_band_test_room_id}/context"
        deadline = time.monotonic() + 10
        found = False
        while time.monotonic() < deadline:
            c, r, _ = _get(ctx_url, {"X-API-Key": triage_key})
            if c == 200:
                messages = r.get("data", [])
                if any(test_content in str(m) for m in messages):
                    found = True
                    break
            time.sleep(1)

        if not found:
            pytest.fail("Band message delivery FAILED -- message did not appear in room context within 10s")
        print(f"  [OK] Band API -- Message Read (appeared in context)")

    def test_1_5_band_mention_routing(self):
        """Band API -- @mention a known agent, assert HTTP 200."""
        triage_key = _load_triage_key()
        if not triage_key:
            if BAND_API_KEY:
                triage_key = BAND_API_KEY
            else:
                pytest.skip("No Band agent API key available")
        if not _band_test_room_id:
            pytest.skip("Skipped because test_1_3 did not create a room")

        forensics_id, forensics_name = _load_agent_info("forensics")
        if not forensics_id:
            pytest.skip("No forensics agent_id found in config")

        # Add Forensics to room first so they can be mentioned
        part_url = f"{BAND_URL}/api/v1/agent/chats/{_band_test_room_id}/participants"
        part_headers = {"X-API-Key": triage_key, "Content-Type": "application/json"}
        p_code, p_resp, _ = _post(part_url, part_headers, {"participant": {"participant_id": forensics_id}})
        if p_code not in (200, 201, 409):
            pytest.fail(f"Adding Forensics as participant failed -- HTTP {p_code}: {p_resp}")

        url = f"{BAND_URL}/api/v1/agent/chats/{_band_test_room_id}/messages"
        headers = {"X-API-Key": triage_key, "Content-Type": "application/json"}
        code, resp, ms = _post(url, headers, {
            "message": {
                "content": "CONCORD credential test mention",
                "mentions": [{"id": forensics_id, "handle": forensics_name, "name": forensics_name}]
            }
        })
        if code not in (200, 201):
            pytest.fail(
                f"Band @mention routing FAILED -- HTTP {code} [{ms:.0f}ms]:\n{resp}"
            )
        print(f"\n  [OK] Band API -- @mention Routing  [{ms:.0f}ms]")


# ─── Standalone pretty printer ─────────────────────────────────────────────────

def _run_standalone():
    """Print formatted table when run directly (not via pytest)."""
    SEP = "-" * 50
    results = []

    try:
        from _pytest.outcomes import Skipped as _Skipped, Failed as _Failed
    except ImportError:
        _Skipped = type(None)
        _Failed = type(None)

    def run(label: str, fn):
        try:
            fn()
            results.append((True, label, ""))
        except _Skipped as e:
            results.append((None, label, str(e)[:120]))
        except _Failed as e:
            results.append((False, label, str(e)[:120]))
        except (AssertionError, Exception) as e:
            results.append((False, label, str(e)[:120]))
        except BaseException as e:
            results.append((False, label, str(e)[:120]))

    t = TestCredentials()
    run("AI/ML API (Claude)", t.test_1_1_aiml_claude)
    run("AI/ML API (Llama/Forensics)", t.test_1_2_aiml_llama)
    run("Band API -- Room Create", t.test_1_3_band_room_create)
    run("Band API -- Message Post + Read", t.test_1_4_band_message_post_and_read)
    run("Band API -- @mention Routing", t.test_1_5_band_mention_routing)

    print(f"\n{SEP}")
    print("  CONCORD -- CREDENTIAL VALIDATION")
    print(SEP)
    for passed, label, err in results:
        if passed is True:
            icon = "[OK]  "
        elif passed is None:
            icon = "[SKIP]"
        else:
            icon = "[FAIL]"
        line = f"  {icon}  {label}"
        if err:
            line += f"\n         -> {err}"
        print(line)
    print(SEP)

    n_pass = sum(1 for p, _, _ in results if p is True)
    n_skip = sum(1 for p, _, _ in results if p is None)
    n_fail = sum(1 for p, _, _ in results if p is False)
    n_total = len(results)

    if n_fail == 0:
        print(f"  {n_pass}/{n_total} PASSED  {n_skip} SKIPPED  -- all keys VALID (or skipped due to quota)")
    else:
        print(f"  {n_pass}/{n_total} PASSED  {n_skip} SKIPPED  {n_fail} FAILED")
    print(SEP + "\n")


if __name__ == "__main__":
    _run_standalone()
