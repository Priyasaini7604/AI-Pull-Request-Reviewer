import json
import sqlite3
import threading
import time
from unittest.mock import MagicMock

import pytest

import app.reviewer as rv
from app.db import ReviewStore, StoredFinding, finding_hash
from app.github_client import ChangedFile
from app.reviewer import ReviewFinding, ReviewResult

REPO, PR = "octo/repo", 7

# Commit 1: the eval line is new-file line 2. Commit 2 adds an import ABOVE it, so the same line is now 3.
FILE_V1 = ChangedFile(filename="app.py", status="modified", patch="@@ -1,1 +1,2 @@\n import os\n+x = eval(inp)")
FILE_V2 = ChangedFile(filename="app.py", status="modified",
                      patch="@@ -1,1 +1,3 @@\n import os\n+import sys\n+x = eval(inp)")


def rf(line, message="eval on user input", severity="high", path="app.py", category="security"):
    return ReviewFinding(path=path, line=line, severity=severity, category=category, message=message)


def result(findings, source="llm", model="test-model", latency_ms=1234):
    return ReviewResult(findings=findings, rejected=[], source=source, model=model, latency_ms=latency_ms)


@pytest.fixture
def store(tmp_path):
    return ReviewStore(tmp_path / "test.db")


def fake_github():
    gh = MagicMock()
    return gh, gh.get_repo.return_value.get_pull.return_value


def submit(gh, store, res, files, sha="sha1"):
    return rv.submit_review(gh, REPO, PR, sha, res, files, store=store)


# ---------- finding_hash ----------

def test_hash_ignores_whitespace_but_not_path_or_code():
    base = finding_hash("a.py", "x = eval(inp)")
    assert finding_hash("a.py", "  x   =  eval(inp)\n") == base  # re-indenting is not a new finding
    assert finding_hash("b.py", "x = eval(inp)") != base
    assert finding_hash("a.py", "y = eval(inp)") != base


# ---------- finding_key_text: what the hash is built from ----------

def test_key_text_is_the_flagged_added_or_context_line_without_the_diff_marker():
    assert rv.finding_key_text(rf(2), [FILE_V1]) == "x = eval(inp)"  # added line
    assert rv.finding_key_text(rf(1), [FILE_V1]) == "import os"  # context line


def test_key_text_falls_back_to_the_message_when_the_line_is_not_in_the_diff():
    assert rv.finding_key_text(rf(50, message="far away"), [FILE_V1]) == "far away"
    nopatch = ChangedFile(filename="app.py", status="added", patch=None)
    assert rv.finding_key_text(rf(2, message="m"), [nopatch]) == "m"


def test_same_code_gets_the_same_hash_after_the_line_number_shifts():
    h1 = rv._stored(rf(2), [FILE_V1]).hash
    h2 = rv._stored(rf(3), [FILE_V2]).hash
    assert h1 == h2


# ---------- ReviewStore ----------

def test_record_review_saves_pr_sha_model_latency_and_findings(store):
    f = StoredFinding("h1", "app.py", 2, "high", "security")
    store.record_review(REPO, PR, "sha1", "test-model", "llm", 1234, [f])
    [review] = store.reviews_for_pr(REPO, PR)
    assert (review["repo"], review["pr_number"], review["commit_sha"]) == (REPO, PR, "sha1")
    assert (review["model"], review["source"], review["latency_ms"]) == ("test-model", "llm", 1234)
    assert review["posted_at"].endswith("+00:00")  # UTC timestamp
    assert store.posted_hashes(REPO, PR) == {"h1"}


def test_hashes_are_scoped_to_one_pr(store):
    store.record_review(REPO, PR, "s", "m", "llm", 1, [StoredFinding("h1", "a.py", 1, "low", "style")])
    assert store.posted_hashes(REPO, PR + 1) == set()
    assert store.posted_hashes("other/repo", PR) == set()
    # the same finding on another PR is allowed to be stored (UNIQUE is per repo+PR)
    store.record_review(REPO, PR + 1, "s", "m", "llm", 1, [StoredFinding("h1", "a.py", 1, "low", "style")])
    assert store.posted_hashes(REPO, PR + 1) == {"h1"}


def test_database_refuses_a_second_copy_of_the_same_finding(store):
    f = StoredFinding("h1", "a.py", 1, "low", "style")
    store.record_review(REPO, PR, "s1", "m", "llm", 1, [f])
    store.record_review(REPO, PR, "s2", "m", "llm", 1, [f._replace(line=9)])  # same hash, moved line
    with sqlite3.connect(store.path) as conn:
        assert conn.execute("SELECT COUNT(*), MIN(line) FROM findings").fetchone() == (1, 1)  # first one kept


def test_data_survives_a_restart(tmp_path):
    ReviewStore(tmp_path / "x.db").record_review(
        REPO, PR, "s", "m", "llm", 1, [StoredFinding("h1", "a.py", 1, "low", "style")])
    assert ReviewStore(tmp_path / "x.db").posted_hashes(REPO, PR) == {"h1"}  # a new object = a new server start


def test_has_review(store):
    assert not store.has_review(REPO, PR)
    store.record_review(REPO, PR, "s", "m", "llm", 1, [])
    assert store.has_review(REPO, PR) and not store.has_review(REPO, PR + 1)


# ---------- submit_review with dedup ----------

def test_same_finding_is_not_posted_again_on_a_new_commit_even_if_its_line_moved(store):
    gh, pr = fake_github()
    assert submit(gh, store, result([rf(2)]), [FILE_V1], "sha1") is True
    assert submit(gh, store, result([rf(3)]), [FILE_V2], "sha2") is False  # same code, now on line 3
    assert pr.create_review.call_count == 1
    assert [r["commit_sha"] for r in store.reviews_for_pr(REPO, PR)] == ["sha1"]


def test_only_new_findings_are_posted_and_the_summary_says_how_many_were_skipped(store):
    gh, pr = fake_github()
    submit(gh, store, result([rf(2)]), [FILE_V1], "sha1")
    v2 = ChangedFile(filename="app.py", status="modified",
                     patch="@@ -1,1 +1,3 @@\n import os\n+x = eval(inp)\n+y = exec(inp)")
    submit(gh, store, result([rf(2), rf(3, message="exec on input", severity="medium")]), [v2], "sha2")
    second = pr.create_review.call_args.kwargs
    assert [c["line"] for c in second["comments"]] == [3]  # only the exec finding
    assert "1 new finding(s)" in second["body"] and "1 finding(s) already reported" in second["body"]
    assert len(store.posted_hashes(REPO, PR)) == 2


def test_a_failed_post_does_not_mark_findings_as_reported(store):
    gh, pr = fake_github()
    pr.create_review.side_effect = RuntimeError("GitHub is down")
    with pytest.raises(RuntimeError):
        submit(gh, store, result([rf(2)]), [FILE_V1])
    assert store.posted_hashes(REPO, PR) == set() and store.reviews_for_pr(REPO, PR) == []
    pr.create_review.side_effect = None
    assert submit(gh, store, result([rf(2)]), [FILE_V1]) is True  # the retry still posts it


def test_duplicates_inside_one_result_are_posted_once(store):
    gh, pr = fake_github()
    submit(gh, store, result([rf(2), rf(2, message="same line, other words")]), [FILE_V1])
    assert len(pr.create_review.call_args.kwargs["comments"]) == 1


def test_clean_pr_gets_one_no_issues_review_then_stays_quiet(store):
    gh, pr = fake_github()
    assert submit(gh, store, result([]), [FILE_V1], "sha1") is True
    assert "No issues found" in pr.create_review.call_args.kwargs["body"]
    assert submit(gh, store, result([]), [FILE_V1], "sha2") is False
    assert pr.create_review.call_count == 1


def test_a_fixed_pr_with_no_findings_does_not_post_a_misleading_all_clear(store):
    gh, pr = fake_github()
    submit(gh, store, result([rf(2)]), [FILE_V1], "sha1")
    assert submit(gh, store, result([]), [FILE_V1], "sha2") is False  # old comments are already on the PR
    assert pr.create_review.call_count == 1


def test_without_a_store_everything_is_posted_as_before():
    gh, pr = fake_github()
    for _ in range(2):
        assert rv.submit_review(gh, REPO, PR, "sha", result([rf(2)]), [FILE_V1]) is True
    assert pr.create_review.call_count == 2


def test_two_reviews_of_the_same_pr_at_once_post_the_finding_only_once(store):
    gh, pr = fake_github()
    pr.create_review.side_effect = lambda **kw: time.sleep(0.3)  # slow GitHub: the 2nd thread arrives meanwhile
    threads = [threading.Thread(target=submit, args=(gh, store, result([rf(2)]), [FILE_V1], f"sha{i}"))
               for i in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert pr.create_review.call_count == 1


def test_static_only_results_are_stored_with_a_readable_model_name(store):
    gh, _ = fake_github()
    submit(gh, store, result([rf(2)], source="static_only", model=None), [FILE_V1])
    assert store.reviews_for_pr(REPO, PR)[0]["model"] == "static-analysis"


def test_message_text_is_not_stored(store):
    # messages come from the LLM / the PR author: the database keeps only metadata
    gh, _ = fake_github()
    submit(gh, store, result([rf(2, message="UNIQUE-MESSAGE-TEXT")]), [FILE_V1])
    with sqlite3.connect(store.path) as conn:
        assert "UNIQUE-MESSAGE-TEXT" not in "\n".join(conn.iterdump())


# ---------- llm_review records model + latency ----------

class FakeClient:
    model = "fake-model-1"

    def __init__(self, reply):
        self._reply = reply

    def complete(self, system, user):
        time.sleep(0.02)
        return self._reply


def test_llm_review_records_the_model_and_how_long_it_took():
    res = rv.llm_review([FILE_V1], [], client=FakeClient(json.dumps({"reviews": []})))
    assert res.source == "llm" and res.model == "fake-model-1" and res.latency_ms >= 20


def test_static_fallback_has_no_model_but_still_records_latency(monkeypatch):
    for name in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    res = rv.llm_review([FILE_V1], [])
    assert res.source == "static_only" and res.model is None and res.latency_ms >= 0


def test_has_review_for_commit(store):
    store.record_review(REPO, PR, "sha1", "m", "llm", 1, [])
    assert store.has_review_for_commit(REPO, PR, "sha1")
    assert not store.has_review_for_commit(REPO, PR, "sha2") and not store.has_review_for_commit(REPO, PR + 1, "sha1")
