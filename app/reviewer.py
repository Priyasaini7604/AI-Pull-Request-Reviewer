"""Review logic: combines analyzer findings with the LLM wrapper into review comments."""
import logging

logger = logging.getLogger(__name__)


def review_pr(repo_full_name: str, pr_number: int) -> None:
    """Review one pull request. STUB: real logic comes in later steps."""
    logger.info("Review requested for %s#%s (stub, nothing done yet)", repo_full_name, pr_number)
