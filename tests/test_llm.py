import httpx
import pytest

from app.llm import LLMError, OpenAICompatClient, get_llm_client

API_KEY = "sk-test-KEY123"


def make_client(handler, **kwargs):
    """Client whose HTTP calls go to `handler` instead of the network."""
    http = httpx.Client(transport=httpx.MockTransport(handler))
    return OpenAICompatClient("https://api.example.com/v1/", API_KEY, "model-x", http=http, **kwargs)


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
