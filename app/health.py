"""/health: is the service configured and able to work? Only local checks, no calls to GitHub or the LLM.

Health checks are hit every few seconds by monitors. Calling the LLM or GitHub from here would burn
rate limits and make "our service is down" depend on a third party. Answers carry no secret values.
"""
import os
import sqlite3
from pathlib import Path

from app.db import default_db_path


def _github_app() -> str:
    key = os.getenv("GITHUB_PRIVATE_KEY_PATH")
    if not os.getenv("GITHUB_APP_ID"):
        return "GITHUB_APP_ID missing"
    if not key or not Path(key).is_file():
        return "private key file not found"
    return "ok"


def _database() -> str:
    path = Path(default_db_path())
    try:
        if path.exists():
            with sqlite3.connect(path, timeout=2) as conn:
                conn.execute("SELECT 1")
        elif not os.access(path.parent, os.W_OK):  # first run: the file will be created here
            return "database folder is not writable"
    except sqlite3.Error:
        return "cannot open the database"
    return "ok"


def check_health() -> tuple[int, dict]:
    """-> (HTTP status, JSON body). 503 when we cannot review PRs at all; 200 'degraded' when only the AI is off."""
    llm_ready = all(os.getenv(n) for n in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"))
    checks = {
        "webhook_secret": "ok" if os.getenv("GITHUB_WEBHOOK_SECRET") else "GITHUB_WEBHOOK_SECRET missing",
        "github_app": _github_app(),
        "database": _database(),
        "llm": "ok" if llm_ready else "not configured (static analysis only)",
    }
    if any(checks[k] != "ok" for k in ("webhook_secret", "github_app", "database")):
        return 503, {"status": "unhealthy", "checks": checks}
    return 200, {"status": "ok" if llm_ready else "degraded", "checks": checks}
