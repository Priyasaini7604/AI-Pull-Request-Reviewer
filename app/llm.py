"""Provider-agnostic LLM access: a tiny interface plus one adapter for OpenAI-compatible APIs."""
import logging
import os
import threading
import time
from pathlib import Path
from typing import Callable, Protocol

import httpx
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")  # explicit path: works from any cwd

logger = logging.getLogger(__name__)


class LLMError(RuntimeError):
    """The LLM could not be reached or answered with something unusable."""


class LLMClient(Protocol):
    """All the reviewer needs from any model. To swap providers, implement this one method."""

    def complete(self, system: str, user: str) -> str:
        """Send one system + one user message, return the model's text reply."""
        ...


RETRY_STATUSES = {429, 500, 502, 503, 504}  # rate limit / server trouble: worth another try. 400, 401, 404: not.


def _retry_after(resp: httpx.Response) -> float | None:
    """Seconds the server asks us to wait ("Retry-After: 7"); None if absent or not a plain number."""
    try:
        return max(0.0, float(resp.headers.get("retry-after", "")))
    except ValueError:
        return None


class OpenAICompatClient:
    """Any API that speaks POST {base_url}/chat/completions: Groq, Gemini, OpenRouter, Mistral, Ollama, OpenAI..."""

    # Shared by all clients: at most 2 requests in flight, so several PRs at once do not trip a free tier's rate limit
    _in_flight = threading.BoundedSemaphore(2)

    def __init__(self, base_url: str, api_key: str, model: str, json_mode: bool = True,
                 timeout: float = 60.0, max_retries: int = 2, max_wait: float = 30.0,
                 http: httpx.Client | None = None, sleep: Callable[[float], None] = time.sleep):
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.api_key = api_key
        self.model = model
        self.json_mode = json_mode
        self.max_retries = max_retries
        self.max_wait = max_wait  # never sleep longer than this between tries
        self._sleep = sleep  # injectable so tests do not really wait
        # connect fails fast (10s); `timeout` is for reading a reply, which can take a while on a big diff
        self._http = http or httpx.Client(timeout=httpx.Timeout(timeout, connect=10.0))

    def complete(self, system: str, user: str) -> str:
        payload = {
            "model": self.model,
            "temperature": 0,  # we want the same answer for the same PR, not creativity
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}  # provider-side guarantee of parseable JSON
        for attempt in range(self.max_retries + 1):
            backoff = min(self.max_wait, 2.0 * 2 ** attempt)  # 2s, 4s, ...
            try:
                with self._in_flight:  # released before sleeping, so a waiting call does not block others
                    resp = self._http.post(self.url, json=payload, headers={"Authorization": f"Bearer {self.api_key}"})
            except httpx.TransportError as exc:  # timeouts, connection resets, DNS: usually temporary
                # Only the exception type: never echo anything that could carry the API key
                problem, wait = f"LLM request failed: {type(exc).__name__}", backoff
            except httpx.HTTPError as exc:  # anything else is a bug on our side: retrying will not fix it
                raise LLMError(f"LLM request failed: {type(exc).__name__}") from exc
            else:
                if resp.status_code == 200:
                    return self._text(resp)
                problem = f"LLM API returned HTTP {resp.status_code}: {resp.text[:200]}"
                if resp.status_code not in RETRY_STATUSES:
                    raise LLMError(problem)
                wait = _retry_after(resp) if _retry_after(resp) is not None else backoff
            # A server asking for a long pause (an exhausted daily quota) will not be ready soon: give up now
            if attempt == self.max_retries or wait > self.max_wait:
                raise LLMError(problem)
            logger.warning("LLM call failed, retrying", extra={"attempt": attempt + 1, "wait_s": wait, "problem": problem[:120]})
            self._sleep(wait)
        raise LLMError("unreachable")  # the loop always returns or raises

    @staticmethod
    def _text(resp: httpx.Response) -> str:
        try:
            return resp.json()["choices"][0]["message"]["content"] or ""
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMError("Unexpected response format from the LLM API") from exc


def get_llm_client() -> LLMClient:
    """Build the client from .env. Raises LLMError when it is not configured."""
    base_url, api_key, model = (os.getenv(n) for n in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"))
    if not (base_url and api_key and model):
        raise LLMError("LLM is not configured: set LLM_BASE_URL, LLM_API_KEY and LLM_MODEL in .env")
    json_mode = os.getenv("LLM_JSON_MODE", "true").strip().lower() not in ("0", "false", "no")
    return OpenAICompatClient(base_url, api_key, model, json_mode=json_mode)
