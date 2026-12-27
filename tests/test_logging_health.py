import io
import json
import logging

import pytest
from fastapi.testclient import TestClient

import app.main as main
from app.logging_config import JsonFormatter, TextFormatter, bind_log_context, log_context, setup_logging
from tests.test_webhook import SECRET, pr_payload, sign


@pytest.fixture
def log_stream():
    """Route our JSON logging into a buffer; restore normal logging afterwards."""
    buf = io.StringIO()
    setup_logging(level="DEBUG", fmt="json", stream=buf)
    yield buf
    setup_logging()  # back to the default handler (replaces ours)


def lines(buf):
    return [json.loads(line) for line in buf.getvalue().splitlines()]


# ---------- structured logging ----------

def test_every_line_is_one_json_object_with_the_extra_fields(log_stream):
    logging.getLogger("t").info("review done", extra={"repo": "octo/repo", "pr": 7, "latency_ms": 1200})
    [entry] = lines(log_stream)
    assert entry["message"] == "review done" and entry["level"] == "INFO" and entry["logger"] == "t"
    assert (entry["repo"], entry["pr"], entry["latency_ms"]) == ("octo/repo", 7, 1200)
    assert entry["ts"].endswith("+00:00")


def test_bound_context_is_added_to_every_line_in_that_scope_only(log_stream):
    log = logging.getLogger("t")
    with log_context(repo="octo/repo", pr=7):
        log.info("inside")
        with log_context(pr=8):  # inner scope can override
            log.info("nested")
    log.info("outside")
    inside, nested, outside = lines(log_stream)
    assert (inside["repo"], inside["pr"]) == ("octo/repo", 7)
    assert nested["pr"] == 8 and nested["repo"] == "octo/repo"
    assert "repo" not in outside and "pr" not in outside


def test_explicit_extra_wins_over_context(log_stream):
    with log_context(pr=1):
        logging.getLogger("t").info("x", extra={"pr": 2})
    assert lines(log_stream)[0]["pr"] == 2


def test_an_extra_cannot_overwrite_the_core_fields(log_stream):
    logging.getLogger("t").info("real message", extra={"level": "FAKE", "ts": "yesterday"})
    [entry] = lines(log_stream)
    assert entry["level"] == "INFO" and entry["ts"] != "yesterday"


def test_exceptions_are_logged_as_fields_not_as_a_broken_multiline_blob(log_stream):
    try:
        raise ValueError("boom")
    except ValueError:
        logging.getLogger("t").exception("failed")
    [entry] = lines(log_stream)  # still exactly one parseable line
    assert entry["exc_type"] == "ValueError" and "boom" in entry["exception"]


def test_non_json_values_do_not_crash_logging(log_stream):
    logging.getLogger("t").info("x", extra={"path": object.__new__(type("Odd", (), {}))})
    assert len(lines(log_stream)) == 1


def test_text_format_is_readable_and_keeps_the_fields():
    buf = io.StringIO()
    setup_logging(level="INFO", fmt="text", stream=buf)
    try:
        logging.getLogger("t").info("hello", extra={"repo": "octo/repo"})
        assert "INFO t: hello | repo=octo/repo" in buf.getvalue()
    finally:
        setup_logging()


def test_setup_is_idempotent_and_leaves_other_handlers_alone(log_stream):
    root = logging.getLogger()
    foreign = logging.NullHandler()
    root.addHandler(foreign)
    try:
        setup_logging(level="INFO", fmt="json", stream=io.StringIO())
        setup_logging(level="INFO", fmt="json", stream=io.StringIO())
        ours = [h for h in root.handlers if getattr(h, "_pr_reviewer_handler", False)]
        assert len(ours) == 1 and foreign in root.handlers
    finally:
        root.removeHandler(foreign)


def test_log_level_and_format_come_from_the_environment(monkeypatch):
    monkeypatch.setenv("LOG_LEVEL", "warning")
    monkeypatch.setenv("LOG_FORMAT", "text")
    buf = io.StringIO()
    try:
        setup_logging(stream=buf)
        logging.getLogger("t").info("quiet")
        logging.getLogger("t").warning("loud")
        assert "quiet" not in buf.getvalue() and "loud" in buf.getvalue() and not buf.getvalue().startswith("{")
    finally:
        monkeypatch.undo()
        setup_logging()


# ---------- webhook logging ----------

def post(client, body, event="pull_request", delivery="d-123", signature=None):
    return client.post("/webhook", content=body, headers={
        "X-GitHub-Event": event, "X-GitHub-Delivery": delivery,
        "X-Hub-Signature-256": signature or sign(body)})


def test_accepted_webhook_logs_repo_pr_and_delivery_id(log_stream, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr(main, "review_pr", lambda *a: None)
    assert post(TestClient(main.app), pr_payload()).status_code == 200
    accepted = [e for e in lines(log_stream) if e["message"] == "webhook accepted"]
    assert accepted and (accepted[0]["repo"], accepted[0]["pr"], accepted[0]["delivery"]) == ("octo/repo", 7, "d-123")


def test_background_review_logs_carry_the_delivery_id_too(log_stream, monkeypatch):
    import app.pipeline as pipeline
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr(pipeline, "_review", lambda *a: "posted")  # the real review_pr, minus the network
    post(TestClient(main.app), pr_payload())
    entry = next(e for e in lines(log_stream) if e["message"] == "review started")
    assert (entry["repo"], entry["pr"], entry["delivery"], entry["sha"]) == ("octo/repo", 7, "d-123", "abc123d")


def test_bad_signature_is_logged_without_the_body_or_the_signature(log_stream, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    body = pr_payload()
    resp = post(TestClient(main.app), body, signature="sha256=" + "0" * 64)
    assert resp.status_code == 401
    text = log_stream.getvalue()
    assert "invalid signature" in text and "octo/repo" not in text and "0" * 64 not in text and SECRET not in text


# ---------- /health ----------

@pytest.fixture
def healthy_env(tmp_path, monkeypatch):
    key = tmp_path / "key.pem"
    key.write_text("not a real key")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("GITHUB_APP_ID", "123")
    monkeypatch.setenv("GITHUB_PRIVATE_KEY_PATH", str(key))
    monkeypatch.setenv("DB_PATH", str(tmp_path / "reviews.db"))
    for name in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.setenv(name, "x")
    return tmp_path


def health():
    return TestClient(main.app).get("/health")


def test_health_ok_needs_no_signature(healthy_env):
    resp = health()
    assert resp.status_code == 200 and resp.json()["status"] == "ok"
    assert set(resp.json()["checks"]) == {"webhook_secret", "github_app", "database", "llm"}


def test_health_is_degraded_but_up_when_only_the_llm_is_missing(healthy_env, monkeypatch):
    monkeypatch.delenv("LLM_API_KEY")
    resp = health()
    assert resp.status_code == 200 and resp.json()["status"] == "degraded"  # static analysis still works
    assert "static analysis only" in resp.json()["checks"]["llm"]


@pytest.mark.parametrize("name", ["GITHUB_WEBHOOK_SECRET", "GITHUB_APP_ID"])
def test_health_is_503_when_a_required_setting_is_missing(healthy_env, monkeypatch, name):
    monkeypatch.delenv(name)
    resp = health()
    assert resp.status_code == 503 and resp.json()["status"] == "unhealthy"


def test_health_is_503_when_the_private_key_file_is_missing(healthy_env, monkeypatch):
    monkeypatch.setenv("GITHUB_PRIVATE_KEY_PATH", str(healthy_env / "nope.pem"))
    assert health().status_code == 503


def test_health_accepts_an_inline_private_key_without_a_file(healthy_env, monkeypatch):
    monkeypatch.delenv("GITHUB_PRIVATE_KEY_PATH")
    assert health().status_code == 503  # no key at all
    monkeypatch.setenv("GITHUB_PRIVATE_KEY", "-----BEGIN RSA PRIVATE KEY-----\nSECRET-KEY-BODY\n-----END RSA PRIVATE KEY-----")
    resp = health()
    assert resp.status_code == 200 and "SECRET-KEY-BODY" not in resp.text


def test_health_is_503_when_the_database_folder_does_not_exist(healthy_env, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(healthy_env / "missing-dir" / "x.db"))
    resp = health()
    assert resp.status_code == 503 and "database" in resp.text


def test_health_works_with_an_existing_database_and_does_not_create_one(healthy_env):
    health()
    assert not (healthy_env / "reviews.db").exists()  # checking must not leave files behind
    from app.db import ReviewStore
    ReviewStore(healthy_env / "reviews.db")
    assert health().status_code == 200


def test_health_never_reveals_secret_values(healthy_env, monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "sk-super-secret-value")
    text = health().text
    assert "sk-super-secret-value" not in text and SECRET not in text and "key.pem" not in text


def test_health_makes_no_network_calls(healthy_env, monkeypatch):
    import socket

    def no_network(*a, **k):
        raise AssertionError("health must not touch the network")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    assert health().status_code == 200
