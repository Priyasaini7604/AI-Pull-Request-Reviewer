"""FastAPI entrypoint: receives GitHub webhooks and triggers a PR review."""
import hashlib
import hmac
import json
import logging
import os

from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from app.health import check_health
from app.logging_config import bind_log_context, setup_logging
from app.pipeline import review_pr

load_dotenv()  # reads .env into os.environ (no-op if the file is missing)
setup_logging()  # JSON lines on stderr (LOG_LEVEL / LOG_FORMAT in .env)
logger = logging.getLogger(__name__)

app = FastAPI(title="AI PR Reviewer")

# PR actions that mean "the code changed or a PR needs (re)review".
# ready_for_review: a draft was skipped when it was opened, so it must be reviewed once it is marked ready.
HANDLED_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}


def verify_signature(body: bytes, signature_header: str | None, secret: str) -> bool:
    """Check GitHub's X-Hub-Signature-256 header against our own HMAC of the raw body."""
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"
    # compare_digest = constant-time compare (blocks timing attacks).
    # Encode to bytes: str inputs with non-ASCII chars would raise TypeError.
    return hmac.compare_digest(expected.encode(), signature_header.encode())


@app.get("/health")
def health():
    """Liveness + config check for monitors and load balancers. No signature needed, reveals no secrets."""
    status, body = check_health()
    return JSONResponse(body, status_code=status)


@app.post("/webhook")
async def webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_event: str | None = Header(default=None),
    x_hub_signature_256: str | None = Header(default=None),
    x_github_delivery: str | None = Header(default=None),
):
    # The delivery id is on every log line of this request, including the background review afterwards
    bind_log_context(delivery=x_github_delivery)
    secret = os.getenv("GITHUB_WEBHOOK_SECRET")
    if not secret:
        # Fail closed: never accept webhooks if we can't verify them
        logger.error("webhook secret is not configured, rejecting delivery", extra={"event_type": x_github_event})
        raise HTTPException(status_code=500, detail="Webhook secret not configured")

    # Must be the RAW bytes: the signature is over exact bytes, not re-serialized JSON
    body = await request.body()
    if not verify_signature(body, x_hub_signature_256, secret):
        logger.warning("webhook rejected: invalid signature", extra={"event_type": x_github_event})
        raise HTTPException(status_code=401, detail="Invalid signature")

    # Ignored events still get 200, otherwise GitHub marks the delivery as failed
    if x_github_event != "pull_request":
        logger.info("webhook ignored", extra={"event_type": x_github_event})
        return {"status": "ignored", "reason": f"event '{x_github_event}' not handled"}

    try:
        payload = json.loads(body)
        action = payload["action"]
        if action not in HANDLED_ACTIONS:
            logger.info("webhook ignored", extra={"event_type": x_github_event, "action": action})
            return {"status": "ignored", "reason": f"action '{action}' not handled"}
        repo_full_name = payload["repository"]["full_name"]
        pull_request = payload["pull_request"]
        pr_number = pull_request["number"]
        head_sha = pull_request["head"]["sha"]
        draft = bool(pull_request.get("draft", False))
        installation_id = (payload.get("installation") or {}).get("id")
    except (ValueError, KeyError, TypeError, AttributeError):
        logger.warning("webhook rejected: malformed payload")
        raise HTTPException(status_code=400, detail="Malformed payload")

    if draft:  # unfinished work: wait for "ready_for_review"
        logger.info("webhook ignored: draft PR", extra={"repo": repo_full_name, "pr": pr_number})
        return {"status": "ignored", "reason": "draft pull request"}
    if installation_id is None:
        # Signed, but not sent by a GitHub App (e.g. an old repository-level webhook): we have no token to act with.
        logger.warning("webhook ignored: no installation id", extra={"repo": repo_full_name, "pr": pr_number})
        return {"status": "ignored", "reason": "not delivered by a GitHub App installation"}

    logger.info("webhook accepted", extra={"repo": repo_full_name, "pr": pr_number, "action": action})

    # Runs AFTER the response is sent, so GitHub gets its 200 well within its 10s timeout
    background_tasks.add_task(review_pr, repo_full_name, pr_number, installation_id, head_sha)
    return {"status": "accepted"}
