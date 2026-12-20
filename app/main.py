"""FastAPI entrypoint: receives GitHub webhooks and triggers a PR review."""
import hashlib
import hmac
import json
import logging
import os

from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request

from app.reviewer import review_pr

load_dotenv()  # reads .env into os.environ (no-op if the file is missing)
logging.basicConfig(level=logging.INFO)

app = FastAPI(title="AI PR Reviewer")

# PR actions that mean "the code changed or a PR needs (re)review"
HANDLED_ACTIONS = {"opened", "synchronize", "reopened"}


def verify_signature(body: bytes, signature_header: str | None, secret: str) -> bool:
    """Check GitHub's X-Hub-Signature-256 header against our own HMAC of the raw body."""
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"
    # compare_digest = constant-time compare (blocks timing attacks).
    # Encode to bytes: str inputs with non-ASCII chars would raise TypeError.
    return hmac.compare_digest(expected.encode(), signature_header.encode())


@app.post("/webhook")
async def webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_event: str | None = Header(default=None),
    x_hub_signature_256: str | None = Header(default=None),
):
    secret = os.getenv("GITHUB_WEBHOOK_SECRET")
    if not secret:
        # Fail closed: never accept webhooks if we can't verify them
        raise HTTPException(status_code=500, detail="Webhook secret not configured")

    # Must be the RAW bytes: the signature is over exact bytes, not re-serialized JSON
    body = await request.body()
    if not verify_signature(body, x_hub_signature_256, secret):
        raise HTTPException(status_code=401, detail="Invalid signature")

    # Ignored events still get 200, otherwise GitHub marks the delivery as failed
    if x_github_event != "pull_request":
        return {"status": "ignored", "reason": f"event '{x_github_event}' not handled"}

    try:
        payload = json.loads(body)
        action = payload["action"]
        if action not in HANDLED_ACTIONS:
            return {"status": "ignored", "reason": f"action '{action}' not handled"}
        repo_full_name = payload["repository"]["full_name"]
        pr_number = payload["pull_request"]["number"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status_code=400, detail="Malformed payload")

    # Runs AFTER the response is sent, so GitHub gets its 200 well within its 10s timeout
    background_tasks.add_task(review_pr, repo_full_name, pr_number)
    return {"status": "accepted"}
