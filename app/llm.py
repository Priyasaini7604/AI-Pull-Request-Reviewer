"""Provider-agnostic LLM access: a tiny interface plus one adapter for OpenAI-compatible APIs."""
import logging
import os
from pathlib import Path
from typing import Protocol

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


class OpenAICompatClient:
    """Any API that speaks POST {base_url}/chat/completions: Groq, Gemini, OpenRouter, Mistral, Ollama, OpenAI..."""

    def __init__(self, base_url: str, api_key: str, model: str, json_mode: bool = True,
                 timeout: float = 60.0, http: httpx.Client | None = None):
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.api_key = api_key
        self.model = model
        self.json_mode = json_mode
        self._http = http or httpx.Client(timeout=timeout)  # `http` lets tests inject a fake transport

    def complete(self, system: str, user: str) -> str:
        payload = {
            "model": self.model,
            "temperature": 0,  # we want the same answer for the same PR, not creativity
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}  # provider-side guarantee of parseable JSON
        try:
            resp = self._http.post(self.url, json=payload, headers={"Authorization": f"Bearer {self.api_key}"})
        except httpx.HTTPError as exc:
            # Only the exception type: never echo anything that could carry the API key
            raise LLMError(f"LLM request failed: {type(exc).__name__}") from exc
        if resp.status_code != 200:
            raise LLMError(f"LLM API returned HTTP {resp.status_code}: {resp.text[:200]}")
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
