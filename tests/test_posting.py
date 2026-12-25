from unittest.mock import MagicMock

import pytest
from github import GithubException

import app.reviewer as rv
from app.analyzers import Finding
from app.github_client import ChangedFile, post_review
from app.reviewer import Rejection, ReviewFinding, ReviewResult

# Hunk 1 covers new lines 1-3 (line 2 added, 1 and 3 context). Hunk 2 covers 20-21. Lines 4-19 are NOT in the diff.
PATCH = "@@ -1,3 +1,3 @@\n keep\n-old\n+new\n tail\n@@ -20,2 +20,2 @@\n ctx\n+added"
FILES = [ChangedFile(filename="app.py", status="modified", patch=PATCH),
         ChangedFile(filename="logo.png", status="added", patch=None)]


def rf(line=2, severity="high", path="app.py", message="msg", suggestion=None, category="security"):
    return ReviewFinding(path=path, line=line, severity=severity, category=category,
                         message=message, suggestion=suggestion)


def result(findings, rejected=None, source="llm"):
    return ReviewResult(findings=findings, rejected=rejected or [], source=source)


# ---------- commentable_lines: which lines GitHub accepts (side=RIGHT) ----------

def test_commentable_lines_are_added_and_context_lines_inside_hunks():
    # removed line "old" has no number; lines 4..19 sit between the hunks, outside the diff
    assert rv.commentable_lines(PATCH) == {1, 2, 3, 20, 21}


def test_commentable_lines_real_github_patch():
    patch = ("@@ -1 +1,3 @@\n-# pr-reviewer-sandbox\n\\ No newline at end of file\n"
             "+# pr-reviewer-sandbox\n+# testing-purpose\n+#for testing")
    assert rv.commentable_lines(patch) == {1, 2, 3}


def test_commentable_lines_ignores_phantom_line_from_trailing_newline():
    assert rv.commentable_lines("@@ -0,0 +1,2 @@\n+a\n+b\n") == {1, 2}


def test_commentable_lines_pure_deletion_has_none():
    assert rv.commentable_lines("@@ -5,2 +4,0 @@\n-x\n-y") == set()


# ---------- split_findings: inline vs summary ----------

def test_split_puts_in_diff_lines_inline_and_the_rest_in_summary():
    in_diff, context, outside, wrong_file, no_patch = (
        rf(line=2), rf(line=3, severity="low"), rf(line=10),
        rf(path="ghost.py", line=1), rf(path="logo.png", line=1))
    inline, summary = rv.split_findings([in_diff, context, outside, wrong_file, no_patch], FILES)
    assert inline == [in_diff, context]  # a context line (unchanged) is still commentable
    assert set(map(id, summary)) == set(map(id, [outside, wrong_file, no_patch]))


def test_split_sorts_by_severity_and_overflow_goes_to_summary(monkeypatch):
    monkeypatch.setattr(rv, "MAX_INLINE_COMMENTS", 2)
    low, high, medium = rf(line=1, severity="low"), rf(line=2, severity="high"), rf(line=3, severity="medium")
    inline, summary = rv.split_findings([low, high, medium], FILES)
    assert inline == [high, medium]  # the two most severe stay inline
    assert summary == [low]  # the least severe is pushed to the summary, not dropped


# ---------- build_review ----------

def test_comments_use_side_right_and_the_findings_line():
    payload = rv.build_review(result([rf(line=2, message="eval is bad", suggestion="use json")]), FILES)
    (comment,) = payload.comments
    assert (comment.path, comment.line, comment.side) == ("app.py", 2, "RIGHT")
    assert "eval is bad" in comment.body and "**Suggestion:** use json" in comment.body
    assert comment.model_dump()["side"] == "RIGHT"  # exactly what PyGithub forwards to GitHub


def test_summary_counts_by_severity_and_lists_findings_outside_the_diff():
    findings = [rf(line=2, severity="high"), rf(line=3, severity="high"), rf(line=10, severity="medium", message="far away")]
    payload = rv.build_review(result(findings), FILES)
    assert "3 finding(s)" in payload.body
    assert "🔴 2 high · 🟠 1 medium · 🟡 0 low" in payload.body
    assert "2 posted as inline comments, 1 listed below" in payload.body
    assert "`app.py:10`: far away" in payload.body
    assert len(payload.comments) == 2  # the line-10 finding must NOT become an inline comment


def test_no_findings_says_so():
    payload = rv.build_review(result([]), FILES)
    assert "No issues found" in payload.body and payload.comments == []


def test_warns_when_ai_was_unavailable_or_a_scanner_failed():
    payload = rv.build_review(result([rf()], source="static_only"), FILES, failed_tools=["gitleaks", "semgrep"])
    assert "AI review was unavailable" in payload.body
    assert "gitleaks, semgrep" in payload.body


def test_dismissed_findings_are_listed_for_audit():
    dismissed = Finding(path="app.py", line=5, end_line=5, tool="gitleaks", rule_id="github-pat",
                        severity="high", message="Secret detected")
    payload = rv.build_review(result([], rejected=[Rejection(finding=dismissed, reason="obvious placeholder")]), FILES)
    assert "1 static finding(s) dismissed" in payload.body
    assert "`app.py:5` (github-pat): obvious placeholder" in payload.body


def test_llm_text_cannot_ping_users_or_blow_up_the_body(monkeypatch):
    payload = rv.build_review(result([rf(message="cc @octocat @everyone " + "x" * 5000)]), FILES)
    body = payload.comments[0].body
    assert "@octocat" not in body and "@\u200boctocat" in body  # mention neutralised
    assert len(body) < 2_000
    monkeypatch.setattr(rv, "MAX_BODY_CHARS", 100)
    assert len(rv.build_review(result([rf(line=10, message="y" * 300)]), FILES).body) < 200


def test_fallback_body_contains_the_inline_findings_too():
    payload = rv.build_review(result([rf(line=2, message="inline one"), rf(line=10, message="outside one")]), FILES)
    assert "inline one" not in payload.body and "outside one" in payload.body
    assert "inline one" in payload.fallback_body and "outside one" in payload.fallback_body


# ---------- post_review (GitHub call, mocked) ----------

def fake_github(create_review_side_effect=None):
    gh = MagicMock()
    repo = gh.get_repo.return_value
    repo.get_commit.return_value = "COMMIT_OBJ"
    pr = repo.get_pull.return_value
    pr.create_review.side_effect = create_review_side_effect
    return gh, repo, pr


COMMENTS = [{"path": "app.py", "line": 2, "side": "RIGHT", "body": "b"}]


def test_post_review_sends_one_comment_review_on_the_analyzed_commit():
    gh, repo, pr = fake_github()
    post_review(gh, "octo/repo", 7, "abc123", "SUMMARY", COMMENTS, "FALLBACK")
    gh.get_repo.assert_called_once_with("octo/repo")
    repo.get_pull.assert_called_once_with(7)
    repo.get_commit.assert_called_once_with("abc123")
    pr.create_review.assert_called_once_with(commit="COMMIT_OBJ", body="SUMMARY", event="COMMENT", comments=COMMENTS)


def test_post_review_retries_summary_only_when_github_rejects_inline_comments():
    reject = GithubException(422, {"message": "Line could not be resolved"}, {})
    gh, _, pr = fake_github(create_review_side_effect=[reject, None])
    post_review(gh, "octo/repo", 7, "abc123", "SUMMARY", COMMENTS, "FALLBACK")
    assert pr.create_review.call_count == 2
    second = pr.create_review.call_args_list[1].kwargs
    assert (second["body"], second["comments"], second["event"]) == ("FALLBACK", [], "COMMENT")


def test_post_review_does_not_swallow_other_errors():
    gh, _, pr = fake_github(create_review_side_effect=GithubException(403, {"message": "forbidden"}, {}))
    with pytest.raises(GithubException):
        post_review(gh, "octo/repo", 7, "abc123", "SUMMARY", COMMENTS, "FALLBACK")
    assert pr.create_review.call_count == 1


def test_post_review_422_without_inline_comments_is_not_retried():
    gh, _, pr = fake_github(create_review_side_effect=GithubException(422, {"message": "bad"}, {}))
    with pytest.raises(GithubException):
        post_review(gh, "octo/repo", 7, "abc123", "SUMMARY", [], "FALLBACK")
    assert pr.create_review.call_count == 1


def test_submit_review_posts_the_built_payload():
    gh, _, pr = fake_github()
    rv.submit_review(gh, "octo/repo", 7, "abc123", result([rf(line=2), rf(line=10)]), FILES, ["bandit"])
    kwargs = pr.create_review.call_args.kwargs
    assert [(c["path"], c["line"], c["side"]) for c in kwargs["comments"]] == [("app.py", 2, "RIGHT")]
    assert "bandit" in kwargs["body"] and "`app.py:10`" in kwargs["body"]
    assert kwargs["event"] == "COMMENT"
