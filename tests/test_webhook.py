import hashlib
import hmac
import json
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

import app.main as main

SECRET = "test-secret"


def sign(body: bytes, secret: str = SECRET) -> str:
    """Build the header GitHub would send."""
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def pr_payload(action: str = "opened", **overrides) -> bytes:
    """What GitHub sends for a pull_request event (only the fields we use). `overrides` replace or add top-level keys."""
    payload = {
        "action": action,
        "repository": {"full_name": "octo/repo"},
        "pull_request": {"number": 7, "draft": False, "head": {"sha": "abc123def456"}},
        "installation": {"id": 42},
    }
    payload.update(overrides)
    return json.dumps({k: v for k, v in payload.items() if v is not None}).encode()


@pytest.fixture
def review_mock(monkeypatch):
    """Set the secret and replace review_pr so we can see if it was called."""
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    mock = MagicMock()
    monkeypatch.setattr(main, "review_pr", mock)
    return mock


@pytest.fixture
def client():
    return TestClient(main.app)


def post(client, body, event="pull_request", signature=None):
    headers = {"X-GitHub-Event": event, "Content-Type": "application/json"}
    if signature is None:
        signature = sign(body)
    headers["X-Hub-Signature-256"] = signature
    return client.post("/webhook", content=body, headers=headers)


@pytest.mark.parametrize("action", ["opened", "synchronize", "reopened", "ready_for_review"])
def test_valid_signature_triggers_review(client, review_mock, action):
    resp = post(client, pr_payload(action))
    assert resp.status_code == 200
    assert resp.json() == {"status": "accepted"}
    # TestClient runs background tasks before returning, so we can assert the call:
    # the review gets the repo, PR number, the App installation to act as, and the exact commit to review
    review_mock.assert_called_once_with("octo/repo", 7, 42, "abc123def456")


def test_draft_pr_is_ignored_until_it_is_ready_for_review(client, review_mock):
    draft = {"number": 7, "draft": True, "head": {"sha": "abc123def456"}}
    resp = post(client, pr_payload("opened", pull_request=draft))
    assert resp.status_code == 200 and resp.json() == {"status": "ignored", "reason": "draft pull request"}
    review_mock.assert_not_called()
    # the same PR, now marked ready: GitHub sends draft=false with action ready_for_review
    post(client, pr_payload("ready_for_review"))
    review_mock.assert_called_once()


def test_webhook_without_installation_is_ignored_not_an_error(client, review_mock):
    # e.g. an old repository-level webhook: signed, but we have no installation token to act with
    resp = post(client, pr_payload(installation=None))
    assert resp.status_code == 200 and resp.json()["status"] == "ignored"
    review_mock.assert_not_called()


@pytest.mark.parametrize("pull_request", [{"number": 7}, {"number": 7, "head": {}}, "not a dict", None])
def test_pr_payload_without_head_sha_is_400(client, review_mock, pull_request):
    resp = post(client, pr_payload(pull_request=pull_request))
    assert resp.status_code == 400
    review_mock.assert_not_called()


def test_garbage_installation_field_does_not_crash(client, review_mock):
    resp = post(client, pr_payload(installation="not a dict"))
    assert resp.status_code == 400
    review_mock.assert_not_called()


def test_invalid_signature_rejected(client, review_mock):
    body = pr_payload()
    resp = post(client, body, signature=sign(body, secret="wrong-secret"))
    assert resp.status_code == 401
    review_mock.assert_not_called()


def test_missing_signature_rejected(client, review_mock):
    resp = client.post("/webhook", content=pr_payload(), headers={"X-GitHub-Event": "pull_request"})
    assert resp.status_code == 401
    review_mock.assert_not_called()


@pytest.mark.parametrize("event", ["issues", "ping", "push"])
def test_wrong_event_ignored(client, review_mock, event):
    resp = post(client, pr_payload(), event=event)
    assert resp.status_code == 200
    assert resp.json()["status"] == "ignored"
    review_mock.assert_not_called()


@pytest.mark.parametrize("action", ["closed", "labeled", "edited"])
def test_wrong_action_ignored(client, review_mock, action):
    resp = post(client, pr_payload(action))
    assert resp.status_code == 200
    assert resp.json()["status"] == "ignored"
    review_mock.assert_not_called()


def test_malformed_json_with_valid_signature_is_400(client, review_mock):
    resp = post(client, b"not json")
    assert resp.status_code == 400
    review_mock.assert_not_called()


def test_missing_secret_fails_closed(client, monkeypatch):
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    resp = post(client, pr_payload())
    assert resp.status_code == 500
