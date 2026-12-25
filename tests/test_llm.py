import httpx
import pytest

from app.llm import LLMError, OpenAICompatClient, get_llm_client

API_KEY = "sk-test-KEY123"


def make_client(handler, **kwargs):
    """Client whose HTTP calls go to `handler` instead of the network, and whose sleeps are only recorded."""
    http = httpx.Client(transport=httpx.MockTransport(handler))
    sleeps = []
    client = OpenAICompatClient("https://api.example.com/v1/", API_KEY, "model-x", http=http,
                                sleep=sleeps.append, **kwargs)
    client.sleeps = sleeps
    return client


def ok_reply(content="hello"):
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


def test_complete_sends_openai_style_request_and_returns_text():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers["authorization"]
        seen["body"] = __import__("json").loads(request.content)
        return ok_reply('{"reviews": []}')

    assert make_client(handler).complete("SYS", "USER") == '{"reviews": []}'
    assert seen["url"] == "https://api.example.com/v1/chat/completions"  # trailing slash handled
    assert seen["auth"] == f"Bearer {API_KEY}"
    assert seen["body"]["model"] == "model-x"
    assert seen["body"]["temperature"] == 0
    assert seen["body"]["messages"] == [{"role": "system", "content": "SYS"}, {"role": "user", "content": "USER"}]
    assert seen["body"]["response_format"] == {"type": "json_object"}


def test_json_mode_can_be_switched_off():
    seen = {}

    def handler(request):
        seen["body"] = __import__("json").loads(request.content)
        return ok_reply()

    make_client(handler, json_mode=False).complete("s", "u")
    assert "response_format" not in seen["body"]


def test_http_error_becomes_llm_error_without_leaking_the_key():
    client = make_client(lambda request: httpx.Response(429, text="rate limit exceeded"))
    with pytest.raises(LLMError, match="429") as exc_info:
        client.complete("s", "u")
    assert API_KEY not in str(exc_info.value)


def test_network_failure_becomes_llm_error_without_leaking_the_key():
    def handler(request):
        raise httpx.ConnectError("boom", request=request)

    with pytest.raises(LLMError, match="ConnectError") as exc_info:
        make_client(handler).complete("s", "u")
    assert API_KEY not in str(exc_info.value)


@pytest.mark.parametrize("body", [{}, {"choices": []}, {"choices": [{"message": {}}]}])
def test_unexpected_response_shape_becomes_llm_error(body):
    with pytest.raises(LLMError, match="Unexpected response"):
        make_client(lambda request: httpx.Response(200, json=body)).complete("s", "u")


def test_get_llm_client_requires_configuration(monkeypatch):
    for name in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(LLMError, match="LLM_BASE_URL"):
        get_llm_client()


def test_get_llm_client_reads_env(monkeypatch):
    monkeypatch.setenv("LLM_BASE_URL", "https://api.example.com/v1")
    monkeypatch.setenv("LLM_API_KEY", API_KEY)
    monkeypatch.setenv("LLM_MODEL", "model-x")
    monkeypatch.setenv("LLM_JSON_MODE", "false")
    client = get_llm_client()
    assert isinstance(client, OpenAICompatClient)
    assert (client.model, client.json_mode) == ("model-x", False)


# ---------- rate limits, timeouts, retries ----------

def scripted(*responses):
    """Handler that returns/raises the given items one by one and counts calls."""
    calls = []

    def handler(request):
        calls.append(request)
        item = responses[min(len(calls), len(responses)) - 1]
        if isinstance(item, Exception):
            raise item
        return item

    handler.calls = calls
    return handler


def test_429_is_retried_and_waits_as_long_as_retry_after_says():
    handler = scripted(httpx.Response(429, headers={"retry-after": "7"}), ok_reply("done"))
    client = make_client(handler)
    assert client.complete("s", "u") == "done"
    assert client.sleeps == [7.0] and len(handler.calls) == 2


def test_server_errors_are_retried_with_growing_backoff():
    handler = scripted(httpx.Response(503), httpx.Response(502), ok_reply("done"))
    client = make_client(handler)
    assert client.complete("s", "u") == "done"
    assert client.sleeps == [2.0, 4.0]


def test_timeouts_and_connection_errors_are_retried():
    def request_error(cls):
        return cls("x", request=httpx.Request("POST", "https://api.example.com"))

    handler = scripted(request_error(httpx.ReadTimeout), request_error(httpx.ConnectError), ok_reply("done"))
    assert make_client(handler).complete("s", "u") == "done"


def test_gives_up_after_max_retries_with_the_last_status():
    handler = scripted(httpx.Response(500, text="boom"))
    client = make_client(handler, max_retries=2)
    with pytest.raises(LLMError, match="500"):
        client.complete("s", "u")
    assert len(handler.calls) == 3 and len(client.sleeps) == 2  # 1 try + 2 retries


@pytest.mark.parametrize("status", [400, 401, 403, 404])
def test_client_errors_are_not_retried(status):
    handler = scripted(httpx.Response(status, text="nope"))
    client = make_client(handler)
    with pytest.raises(LLMError, match=str(status)):
        client.complete("s", "u")
    assert len(handler.calls) == 1 and client.sleeps == []


def test_a_long_retry_after_is_not_waited_for():
    # e.g. a daily quota that resets in an hour: waiting would only block a worker, so fail fast and let the caller fall back
    handler = scripted(httpx.Response(429, headers={"retry-after": "3600"}), ok_reply())
    client = make_client(handler, max_wait=30)
    with pytest.raises(LLMError, match="429"):
        client.complete("s", "u")
    assert len(handler.calls) == 1 and client.sleeps == []


def test_retry_after_that_is_not_a_number_falls_back_to_backoff():
    handler = scripted(httpx.Response(429, headers={"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"}), ok_reply("done"))
    client = make_client(handler)
    assert client.complete("s", "u") == "done" and client.sleeps == [2.0]


def test_the_key_never_appears_in_retry_logs(caplog):
    caplog.set_level("WARNING")
    make_client(scripted(httpx.Response(500, text="oops"), ok_reply())).complete("s", "u")
    assert caplog.records and API_KEY not in caplog.text


def test_requests_in_flight_are_capped():
    assert OpenAICompatClient._in_flight._value == 2
