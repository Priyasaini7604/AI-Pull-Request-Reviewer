import io
import json
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from github import GithubException

import app.pipeline as pl
import app.reviewer as rv
from app.analyzers import AnalysisResult, Finding
from app.db import ReviewStore
from app.github_client import ChangedFile
from app.logging_config import setup_logging

REPO, PR, INSTALL, SHA = "octo/repo", 7, 42, "abc123def456"
PATCH = "@@ -0,0 +1,3 @@\n+import os\n+x = eval(inp)\n+y = 2"  # eval is new-file line 2
CODE = ChangedFile(filename="app.py", status="added", patch=PATCH)
EVAL = Finding(path="app.py", line=2, end_line=2, tool="semgrep", rule_id="python-eval-exec",
               severity="high", message="eval runs arbitrary code")
CONFIRM = {"id": 1, "verdict": "confirm", "reason": "r", "severity": "high", "category": "security",
           "message": "eval on user input", "suggestion": "use ast.literal_eval"}


class FakeLLM:
    model = "fake-llm"

    def __init__(self, reply=None, error=None):
        self.reply = json.dumps({"reviews": [CONFIRM]}) if reply is None else reply
        self.error, self.calls = error, 0

    def complete(self, system, user):
        self.calls += 1
        if self.error:
            raise self.error
        return self.reply


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Everything outside our code is replaced: GitHub, the scanners, the LLM. The store is a real SQLite file."""
    gh = MagicMock()
    pull = gh.get_repo.return_value.get_pull.return_value
    state = SimpleNamespace(gh=gh, pull=pull, files=[CODE], head=SHA, downloaded=[], analyzed=[],
                            analysis=AnalysisResult(findings=[EVAL], failed_tools=[], secret_lines=set()),
                            llm=FakeLLM(), store=ReviewStore(tmp_path / "t.db"), files_error=None)

    def fake_changed_files(*args):
        if state.files_error:
            raise state.files_error
        return state.files

    @contextmanager
    def fake_download(gh_, repo, sha, files):
        state.downloaded.append([f.filename for f in files])
        yield tmp_path

    def fake_analyze(root, files):
        state.analyzed.append([f.filename for f in files])
        return state.analysis

    monkeypatch.setattr(pl, "get_installation_client", lambda installation_id: gh)
    monkeypatch.setattr(pl, "get_pr_head_sha", lambda *a: state.head)
    monkeypatch.setattr(pl, "get_changed_files", fake_changed_files)
    monkeypatch.setattr(pl, "download_pr_files", fake_download)
    monkeypatch.setattr(pl, "analyze", fake_analyze)
    monkeypatch.setattr(rv, "get_llm_client", lambda: state.llm)
    monkeypatch.setattr(pl, "get_store", lambda: state.store)
    return state


def run():
    return pl.review_pr(REPO, PR, INSTALL, SHA)


def posted_review(env):
    return env.pull.create_review.call_args.kwargs


# ---------- the happy path ----------

def test_review_is_posted_with_the_confirmed_finding_inline(env):
    assert run() == "posted"
    review = posted_review(env)
    assert [(c["path"], c["line"], c["side"]) for c in review["comments"]] == [("app.py", 2, "RIGHT")]
    assert "eval on user input" in review["comments"][0]["body"] and review["event"] == "COMMENT"
    env.gh.get_repo.return_value.get_commit.assert_called_with(SHA)  # anchored to the commit we analysed


def test_the_review_is_saved_with_sha_model_and_latency(env):
    run()
    [saved] = env.store.reviews_for_pr(REPO, PR)
    assert (saved["commit_sha"], saved["model"], saved["source"]) == (SHA, "fake-llm", "llm")
    assert saved["latency_ms"] >= 0 and len(env.store.posted_hashes(REPO, PR)) == 1


def test_the_same_commit_reviewed_twice_posts_once_and_the_second_run_does_no_work(env):
    assert run() == "posted"
    assert run() == "already_reviewed"  # e.g. "Redeliver" in GitHub: must not repeat Semgrep and the LLM call
    assert env.pull.create_review.call_count == 1 and len(env.analyzed) == 1 and env.llm.calls == 1


def test_a_commit_whose_post_failed_is_reviewed_again(env):
    env.pull.create_review.side_effect = GithubException(502, {"message": "bad gateway"}, {})
    assert run() == "failed"
    env.pull.create_review.side_effect = None
    assert run() == "posted"  # not "already_reviewed": only a posted review counts


def test_a_new_commit_with_the_same_finding_on_a_moved_line_does_not_repost(env):
    run()
    moved = "@@ -0,0 +1,4 @@\n+import os\n+import sys\n+x = eval(inp)\n+y = 2"  # eval is line 3 now
    env.files = [ChangedFile(filename="app.py", status="added", patch=moved)]
    env.analysis = AnalysisResult(findings=[EVAL.model_copy(update={"line": 3, "end_line": 3})],
                                  failed_tools=[], secret_lines=set())
    env.head = "newsha999"
    assert pl.review_pr(REPO, PR, INSTALL, "newsha999") == "nothing_new"
    assert env.pull.create_review.call_count == 1


# ---------- what is skipped ----------

def test_a_stale_event_is_skipped_before_any_work_is_done(env):
    env.head = "a-newer-commit"
    assert run() == "stale"
    assert env.downloaded == [] and env.analyzed == [] and env.pull.create_review.call_count == 0


def test_a_pr_with_only_lock_and_binary_files_is_not_reviewed(env):
    env.files = [ChangedFile(filename="package-lock.json", status="modified", patch="@@ -1 +1 @@\n+x"),
                 ChangedFile(filename="logo.png", status="added", patch=None)]
    assert run() == "no_reviewable_files"
    assert env.downloaded == [] and env.pull.create_review.call_count == 0


def test_only_reviewable_files_are_downloaded_and_scanned_and_skipped_ones_are_listed(env):
    lock = ChangedFile(filename="poetry.lock", status="modified", patch="@@ -1 +1 @@\n+x")
    env.files = [lock, CODE]
    run()
    assert env.downloaded == [["app.py"]] and env.analyzed == [["app.py"]]
    body = posted_review(env)["body"]
    assert "1 file(s) not reviewed" in body and "poetry.lock" in body


# ---------- failures ----------

def test_one_failed_scanner_still_posts_with_a_warning(env):
    env.analysis = AnalysisResult(findings=[EVAL], failed_tools=["gitleaks"], secret_lines=set())
    assert run() == "posted"
    assert "gitleaks" in posted_review(env)["body"]


def test_all_scanners_failing_posts_nothing_instead_of_a_false_all_clear(env, caplog):
    env.analysis = AnalysisResult(findings=[], failed_tools=["semgrep", "bandit", "gitleaks"], secret_lines=set())
    assert run() == "scanners_failed"
    assert env.pull.create_review.call_count == 0 and env.llm.calls == 0
    assert any("every scanner failed" in r.message for r in caplog.records)


def test_llm_down_still_posts_the_static_findings_with_a_warning(env):
    from app.llm import LLMError
    env.llm = FakeLLM(error=LLMError("429"))
    assert run() == "posted"
    review = posted_review(env)
    assert "static-analysis results only" in review["body"] and len(review["comments"]) == 1
    assert env.store.reviews_for_pr(REPO, PR)[0]["source"] == "static_only"


def test_an_error_in_any_step_is_logged_and_never_raised(env, caplog):
    env.files_error = GithubException(500, {"message": "GitHub is down"}, {})
    assert run() == "failed"  # returned, not raised: there is nobody to catch it in a background task
    assert env.pull.create_review.call_count == 0
    assert any(r.levelname == "ERROR" and r.exc_info for r in caplog.records)  # the traceback is in the log


def test_a_rejected_post_saves_nothing_so_the_next_run_tries_again(env):
    env.pull.create_review.side_effect = GithubException(403, {"message": "forbidden"}, {})
    assert run() == "failed"
    assert env.store.reviews_for_pr(REPO, PR) == [] and env.store.posted_hashes(REPO, PR) == set()
    env.pull.create_review.side_effect = None
    assert run() == "posted"  # nothing was lost


# ---------- logging and limits ----------

def test_start_and_finish_are_logged_with_repo_pr_sha_outcome_and_duration(env):
    buf = io.StringIO()
    setup_logging(level="INFO", fmt="json", stream=buf)
    try:
        run()
    finally:
        setup_logging()
    entries = [json.loads(line) for line in buf.getvalue().splitlines()]
    assert [e["message"] for e in entries if e["message"].startswith("review ")] == ["review started", "review finished"]
    finished = next(e for e in entries if e["message"] == "review finished")
    assert (finished["repo"], finished["pr"], finished["sha"], finished["outcome"]) == (REPO, PR, "abc123d", "posted")
    assert finished["duration_ms"] >= 0
    assert all(e["repo"] == REPO for e in entries if e["logger"] != "app.reviewer")  # every pipeline line has context


def test_at_most_two_reviews_run_at_the_same_time(monkeypatch):
    active, peak, guard = 0, 0, threading.Lock()

    def slow_review(*args):
        nonlocal active, peak
        with guard:
            active += 1
            peak = max(peak, active)
        time.sleep(0.05)
        with guard:
            active -= 1
        return "posted"

    monkeypatch.setattr(pl, "_review", slow_review)
    threads = [threading.Thread(target=pl.review_pr, args=(REPO, n, INSTALL, SHA)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert peak == pl.MAX_CONCURRENT_REVIEWS == 2


def test_the_store_is_created_lazily_once(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "lazy.db"))
    monkeypatch.setattr(pl, "_store", None)
    assert not (tmp_path / "lazy.db").exists()  # importing the module did not touch the disk
    first = pl.get_store()
    assert first is pl.get_store() and (tmp_path / "lazy.db").exists()


# ---------- with the real scanners ----------

def test_a_vulnerable_pr_goes_through_the_real_scanners_end_to_end(env, monkeypatch, tmp_path):
    from benchmark.cases_vuln import VULNERABLE
    import app.analyzers as an
    case = next(c for c in VULNERABLE if c.id == "sql-format-delete")
    files = case.changed_files()

    @contextmanager
    def write_files(gh_, repo, sha, kept):  # stand-in for the GitHub download: write the PR's files to disk
        root = tmp_path / "pr"
        for name, text in case.after.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        yield root

    monkeypatch.setattr(pl, "download_pr_files", write_files)
    monkeypatch.setattr(pl, "analyze", an.analyze)  # the real one this time
    env.files = files
    env.llm = FakeLLM(json.dumps({"reviews": [{"id": 1, "verdict": "confirm", "reason": "r", "severity": "high",
                                               "category": "security", "message": "SQL injection via format()"}]}))
    assert run() == "posted"
    comments = posted_review(env)["comments"]
    line = case.truth[0].line
    assert any(c["path"] == "orders.py" and abs(c["line"] - line) <= 2 for c in comments)
    assert env.llm.calls == 1
