"""
Concord — One-Command Demo Runner

Usage:
    python demo/run_demo.py [--host ORCHESTRATOR_HOST] [--fresh]

Fires the synthetic SQL-injection alert at the running orchestrator,
then opens the live dashboard in the default browser.

Pass --fresh to use a new incident ID each run (for repeatability testing).
"""
from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path
from datetime import datetime, timezone, timedelta

try:
    import httpx
except ImportError:
    print("httpx not installed. Run: pip install httpx")
    sys.exit(1)


def load_alert(fresh: bool) -> dict:
    payload_path = Path(__file__).parent / "alert_payload.json"
    alert = json.loads(payload_path.read_text(encoding="utf-8"))
    if fresh:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        alert["incident_id"] = f"INC-DEMO-{ts}"
        alert["timestamp"] = datetime.now(timezone.utc).isoformat()
    return alert


def main() -> None:
    parser = argparse.ArgumentParser(description="Concord demo runner")
    parser.add_argument("--host", default="http://127.0.0.1:8000",
                        help="Orchestrator base URL (default: http://127.0.0.1:8000)")
    parser.add_argument("--fresh", action="store_true",
                        help="Generate a fresh incident ID for repeatability")
    args = parser.parse_args()

    host = args.host.rstrip("/")
    alert = load_alert(args.fresh)

    print(f"""
╔══════════════════════════════════════════════════════╗
║           CONCORD — Demo Alert Trigger                 ║
╚══════════════════════════════════════════════════════╝
Orchestrator : {host}
Incident ID  : {alert.get('incident_id')}
Source       : {alert.get('source')}
System       : {alert.get('affected_system')}
""")

    print("📡 Firing alert at orchestrator…")
    try:
        response = httpx.post(
            f"{host}/alert",
            json=alert,
            timeout=30,
        )
        response.raise_for_status()
        result = response.json()
        print(f"✅ Alert accepted!")
        print(f"   Incident ID : {result.get('incident_id')}")
        print(f"   Room ID     : {result.get('room_id', 'pending')}")
        print(f"   Status      : {result.get('status')}")
    except httpx.ConnectError:
        print(f"❌ Could not connect to orchestrator at {host}")
        print("   Make sure the orchestrator is running:")
        print("   python -m uvicorn orchestrator.main:app --port 8000")
        sys.exit(1)
    except Exception as exc:  # noqa: BLE001
        print(f"❌ Error: {exc}")
        sys.exit(1)

    dashboard_url = f"{host}/dashboard"
    print(f"\n🖥️  Opening dashboard: {dashboard_url}")
    webbrowser.open(dashboard_url)

    print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
DEMO SEQUENCE:
  1. Watch the Room fill: Triage → Forensics → Containment
  2. Observe Communications remain DORMANT until The Gate opens
  3. Gate opens the moment Containment's post completes
  4. Communications drafts the notification [PENDING APPROVAL]
  5. In the Band room, post as the Human Analyst:
       @Root-Cause Analyst APPROVE
  6. Root-Cause Analyst synthesises the full post-incident report
  7. Incident CLOSED in under 3 minutes
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")


if __name__ == "__main__":
    main()
