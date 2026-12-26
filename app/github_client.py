"""GitHub access via PyGithub: authenticate as a GitHub App, fetch PR files, download them."""
import logging
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from github import Auth, Github, GithubException, GithubIntegration, GithubRetry
from pydantic import BaseModel

logger = logging.getLogger(__name__)

# The Contents API only returns file bodies up to 1 MB; also keeps analyzers fast
MAX_FILE_BYTES = 1_000_000

GITHUB_TIMEOUT = 30  # seconds per HTTP request: a hung connection must not block a worker forever


def _retry_policy() -> GithubRetry:
    """Retry rules for GitHub calls: few tries, and never sleep for long.

    - Only idempotent methods are retried. A retried POST could post the same review twice
      (GitHub may have processed the first one even if the answer got lost).
    - max_rate_limit_wait: PyGithub would otherwise sleep until the rate limit resets (up to an hour)
      inside a background task. Past this cap it raises, we log it, and the next push/redelivery retries.
    """
    return GithubRetry(total=4, backoff_factor=1, secondary_rate_wait=30, max_rate_limit_wait=60,
                       allowed_methods=frozenset({"GET", "HEAD", "OPTIONS"}))


class ChangedFile(BaseModel):
    filename: str
    status: str  # added | modified | removed | renamed | ...
    patch: str | None = None  # None for binary files or very large diffs


def _private_key() -> str:
    """The App's private key (PEM text): from GITHUB_PRIVATE_KEY, or from the file GITHUB_PRIVATE_KEY_PATH.

    The inline variable exists for hosts without secret files (e.g. Railway). Web consoles often store
    the key's line breaks as a literal backslash-n, so those are turned back into real newlines.
    """
    inline = os.getenv("GITHUB_PRIVATE_KEY")
    if inline:
        return inline.replace("\\n", "\n")
    key_path = os.getenv("GITHUB_PRIVATE_KEY_PATH")
    if not key_path:
        raise RuntimeError("Set GITHUB_PRIVATE_KEY_PATH (or GITHUB_PRIVATE_KEY) in .env")
    try:
        return Path(key_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"Cannot read private key file at {key_path}") from exc


def _app_auth() -> Auth.AppAuth:
    """App-level auth (App ID + private key). PyGithub turns this into a short-lived JWT."""
    app_id = os.getenv("GITHUB_APP_ID")
    if not app_id:
        raise RuntimeError("Set GITHUB_APP_ID in .env")
    return Auth.AppAuth(app_id, _private_key())


def get_installation_client(installation_id: int) -> Github:
    """Return a Github client that acts as our App on ONE installation (repo/org)."""
    integration = GithubIntegration(auth=_app_auth(), per_page=100, timeout=GITHUB_TIMEOUT, retry=_retry_policy())
    # No network call here: the installation token is fetched lazily on the first API
    # request and refreshed automatically when it expires (~1 hour).
    return integration.get_github_for_installation(installation_id)


def get_changed_files(gh: Github, repo_full_name: str, pr_number: int) -> list[ChangedFile]:
    """List the files a PR changes, with their diff (patch)."""
    pr = gh.get_repo(repo_full_name).get_pull(pr_number)
    # get_files() is paginated; iterating fetches every page (GitHub caps it at 3000 files)
    return [ChangedFile(filename=f.filename, status=f.status, patch=f.patch) for f in pr.get_files()]


def get_pr_head_sha(gh: Github, repo_full_name: str, pr_number: int) -> str:
    """Commit SHA of the PR's latest commit (the version we want to analyze)."""
    return gh.get_repo(repo_full_name).get_pull(pr_number).head.sha


def post_review(gh: Github, repo_full_name: str, pr_number: int, head_sha: str,
                body: str, comments: list[dict], fallback_body: str) -> None:
    """Post ONE review on the PR. Event is COMMENT: a bot must never approve or block a merge.

    GitHub validates every inline comment and rejects the WHOLE review (422) if even one
    line is not part of the diff. We pre-check lines, but if GitHub still disagrees we retry
    once with everything in the summary, so the review is never lost.
    """
    repo = gh.get_repo(repo_full_name)
    pr = repo.get_pull(pr_number)
    commit = repo.get_commit(head_sha)  # anchor the comments to the exact commit we analyzed
    try:
        pr.create_review(commit=commit, body=body, event="COMMENT", comments=comments)
    except GithubException as exc:
        if exc.status != 422 or not comments:
            raise
        logger.warning("GitHub rejected the inline comments (422: %s); posting a summary-only review", exc.data)
        pr.create_review(commit=commit, body=fallback_body, event="COMMENT", comments=[])


@contextmanager
def download_pr_files(
    gh: Github, repo_full_name: str, head_sha: str, files: list[ChangedFile]
) -> Iterator[Path]:
    """Download changed files at head_sha into a temp dir; the dir is deleted on exit.

    Usage:  with download_pr_files(gh, repo, sha, files) as root:  run analyzers on root
    """
    repo = gh.get_repo(repo_full_name)
    with tempfile.TemporaryDirectory(prefix="pr-review-") as tmp:
        root = Path(tmp).resolve()
        for f in files:
            if f.status == "removed":  # nothing to download, file is gone at head_sha
                continue
            # Path-traversal guard: a filename must never land outside our temp dir
            target = (root / f.filename).resolve()
            if not target.is_relative_to(root):
                logger.warning("Skipping suspicious path: %s", f.filename)
                continue
            try:
                content = repo.get_contents(f.filename, ref=head_sha)
            except GithubException as exc:  # e.g. 404: file vanished after a new push
                logger.warning("Could not fetch %s: %s", f.filename, exc)
                continue
            # A list means a directory; type != "file" means e.g. a submodule
            if isinstance(content, list) or content.type != "file":
                continue
            if content.size > MAX_FILE_BYTES:
                logger.warning("Skipping large file %s (%s bytes)", f.filename, content.size)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content.decoded_content)
        yield root
