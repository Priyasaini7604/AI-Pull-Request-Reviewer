"""review_pr(): the whole pipeline for one pull request. Runs in the background after a webhook was accepted.

    GitHub App client -> changed files -> skip lock/generated/binary -> download at the PR's head commit
    -> Semgrep + Bandit + gitleaks -> LLM review in chunks -> drop findings already posted -> post one review

Every step already exists and is tested on its own; this module only chains them and decides what to do
when one of them fails. It never raises: there is nobody to catch an exception in a background task.
"""
import logging
import threading
import time

from app.analyzers import analyze
from app.db import ReviewStore
from app.github_client import download_pr_files, get_changed_files, get_installation_client, get_pr_head_sha
from app.large_pr import select_files
from app.logging_config import log_context
from app.reviewer import llm_review, submit_review

logger = logging.getLogger(__name__)

ALL_SCANNERS = {"semgrep", "bandit", "gitleaks"}

# FastAPI runs background tasks in a thread pool (~40 threads). Without a cap, 40 PRs arriving at once would start
# 40 Semgrep processes and 40 LLM requests. Two at a time; the rest wait their turn.
MAX_CONCURRENT_REVIEWS = 2
_slots = threading.BoundedSemaphore(MAX_CONCURRENT_REVIEWS)

_store: ReviewStore | None = None
_store_lock = threading.Lock()


def get_store() -> ReviewStore:
    """One shared store, created on first use (so importing this module never touches the disk)."""
    global _store
    with _store_lock:
        if _store is None:
            _store = ReviewStore()
        return _store


def review_pr(repo_full_name: str, pr_number: int, installation_id: int, head_sha: str) -> str:
    """Review one PR at `head_sha` and post the result. Returns what happened (also logged):
    posted | nothing_new | already_reviewed | stale | no_reviewable_files | scanners_failed | failed
    """
    with log_context(repo=repo_full_name, pr=pr_number, sha=head_sha[:7]):  # on every log line below
        started = time.perf_counter()
        logger.info("review started")
        try:
            with _slots:
                outcome = _review(repo_full_name, pr_number, installation_id, head_sha)
        except Exception:  # noqa: BLE001: a failed review must be logged, not crash the worker thread silently
            logger.exception("review failed")
            outcome = "failed"
        logger.info("review finished", extra={"outcome": outcome, "duration_ms": round((time.perf_counter() - started) * 1000)})
        return outcome


def _review(repo: str, pr: int, installation_id: int, head_sha: str) -> str:
    gh = get_installation_client(installation_id)

    # The webhook can be minutes old (we waited for a free slot). If the PR has a newer commit by now, the webhook
    # for that commit is on its way: reviewing the old one would post comments on code that no longer exists.
    current = get_pr_head_sha(gh, repo, pr)
    if current != head_sha:
        logger.info("stale event: the PR has a newer commit, skipping", extra={"newer_sha": current[:7]})
        return "stale"

    store = get_store()
    if store.has_review_for_commit(repo, pr, head_sha):
        # A redelivery or duplicate webhook for a commit we already reviewed: skip the slow work (scanners, LLM)
        logger.info("this commit was already reviewed, skipping")
        return "already_reviewed"

    files = get_changed_files(gh, repo, pr)
    reviewable, skipped = select_files(files)
    logger.info("files selected", extra={"changed": len(files), "reviewed": len(reviewable), "skipped": len(skipped)})
    if not reviewable:
        return "no_reviewable_files"

    with download_pr_files(gh, repo, head_sha, reviewable) as root:  # temp dir, deleted when the block ends
        analysis = analyze(root, reviewable)
    logger.info("static analysis done", extra={"findings": len(analysis.findings), "failed_tools": analysis.failed_tools})
    if ALL_SCANNERS <= set(analysis.failed_tools):
        # No scanner worked: a review would say "no issues found" about code nobody looked at.
        logger.error("every scanner failed, not posting a review")
        return "scanners_failed"

    result = llm_review(reviewable, analysis.findings, analysis.secret_lines)
    logger.info("llm review done", extra={"source": result.source, "model": result.model,
                                          "findings": len(result.findings), "llm_ms": result.latency_ms,
                                          "ai_skipped_files": len(result.ai_skipped_files)})

    posted = submit_review(gh, repo, pr, head_sha, result, reviewable, analysis.failed_tools,
                           store=store, skipped=skipped)
    return "posted" if posted else "nothing_new"
