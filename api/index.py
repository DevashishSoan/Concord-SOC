"""
Vercel entrypoint — re-exports the FastAPI ASGI app.

Vercel's Python runtime supports ASGI natively; we just export `app`.
Mangum is NOT used here (that's AWS Lambda only).
"""
import sys
import os
from pathlib import Path

# Make sure the project root (one level up from api/) is on sys.path
# so `orchestrator`, `agents`, etc. are importable.
_root = Path(__file__).parent.parent
if str(_root) not in sys.path:
    sys.path.insert(0, str(_root))

# On Vercel the filesystem is read-only except /tmp.
# Override the DB path to /tmp so SQLite writes don't crash.
if not os.getenv("CONCORD_DB_PATH"):
    os.environ["CONCORD_DB_PATH"] = "/tmp/concord.db"

# Also override the audit log path to /tmp
if not os.getenv("CONCORD_LOG_PATH"):
    os.environ["CONCORD_LOG_PATH"] = "/tmp/incidents.jsonl"

from orchestrator.main import app  # noqa: E402  – path fix must come first
