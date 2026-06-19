"""
Concord — Start All Processes

Launches all five agents + the orchestrator concurrently as subprocesses.
Press Ctrl+C once to cleanly stop everything.

Usage:
    python start_all.py
"""
from __future__ import annotations

import asyncio
import os
import signal
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
import subprocess
import sys
from pathlib import Path
from dotenv import load_dotenv
load_dotenv()


BASE = Path(__file__).parent

PROCESSES = [
    # Orchestrator (FastAPI)
    {
        "name": "Orchestrator",
        "cmd": [
            sys.executable, "-m", "uvicorn",
            "orchestrator.main:app",
            "--host", "0.0.0.0",
            "--port", os.getenv("ORCHESTRATOR_PORT", "8000"),
            "--log-level", "warning",
        ],
    },
    # Five Band agents
    {"name": "Triage",             "cmd": [sys.executable, "agents/triage_agent.py"]},
    {"name": "Forensics",          "cmd": [sys.executable, "agents/forensics_agent.py"]},
    {"name": "Containment",        "cmd": [sys.executable, "agents/containment_agent.py"]},
    {"name": "Communications",     "cmd": [sys.executable, "agents/communications_agent.py"]},
    {"name": "Root-Cause Analyst", "cmd": [sys.executable, "agents/rootcause_agent.py"]},
]

COLORS = {
    "Orchestrator":      "\033[94m",  # blue
    "Triage":            "\033[93m",  # yellow
    "Forensics":         "\033[95m",  # magenta
    "Containment":       "\033[92m",  # green
    "Communications":    "\033[96m",  # cyan
    "Root-Cause Analyst":"\033[91m",  # red
}
RESET = "\033[0m"


def prefix(name: str) -> str:
    color = COLORS.get(name, "")
    return f"{color}[{name:<18}]{RESET} "


async def stream_output(proc: asyncio.subprocess.Process, name: str) -> None:
    """Forward stdout/stderr from each subprocess with a coloured prefix."""
    while True:
        line = await proc.stdout.readline()
        if not line:
            break
        print(prefix(name) + line.decode(errors="replace").rstrip())


async def main() -> None:
    print("""
╔══════════════════════════════════════════════════════════════╗
║                   CONCORD — Starting Up                        ║
║  Autonomous Security Operations Center · Coordinated by Band ║
╚══════════════════════════════════════════════════════════════╝
""")

    procs: list[tuple[asyncio.subprocess.Process, str]] = []
    tasks: list[asyncio.Task] = []

    for spec in PROCESSES:
        name = spec["name"]
        cmd = spec["cmd"]
        print(f"  ▶ Starting {name}…")
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(BASE),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env={**os.environ},
        )
        procs.append((proc, name))
        tasks.append(asyncio.create_task(stream_output(proc, name)))

    print(f"""
All processes launched.
  Landing    → http://localhost:{os.getenv('ORCHESTRATOR_PORT', '8000')}/
  Dashboard  → http://localhost:{os.getenv('ORCHESTRATOR_PORT', '8000')}/dashboard
  Fire alert → python demo/run_demo.py

Press Ctrl+C to stop all processes.
""")

    def shutdown(*_) -> None:
        print("\n\033[93mShutting down all processes…\033[0m")
        for proc, name in procs:
            try:
                proc.terminate()
            except Exception:
                pass

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    try:
        await asyncio.gather(*tasks, return_exceptions=True)
    except Exception:
        pass


if __name__ == "__main__":
    asyncio.run(main())
