"""Vendor-neutral BYO-key LLM provider abstraction (stdlib HTTPS only).

Zero extra runtime dependencies; keeps ``pip-audit`` surface minimal.
Never logs API keys, never puts keys in URL query strings, and scrubs provider
error bodies before raising ``ProviderError``.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any, Protocol

DEFAULT_HTTP_TIMEOUT_SECONDS = 60

HttpPostFn = Callable[[str, dict[str, str], dict[str, Any], int], dict[str, Any]]


class ProviderError(RuntimeError):
    """Raised when an LLM provider call is misconfigured or fails safely."""


class LLMProvider(Protocol):
    """Swappable LLM interface (OpenAI-compatible, Anthropic, Gemini, future local)."""

    provider_name: str
    model_name: str

    def complete_json(self, *, system_prompt: str, user_prompt: str) -> str: ...


def _default_https_post(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    timeout: int,
) -> dict[str, Any]:
    if not url.startswith("https://"):
        raise ProviderError(f"Refusing non-HTTPS LLM endpoint: {url}")
    encoded = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310
        url,
        data=encoded,
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise ProviderError(f"LLM provider returned HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ProviderError(f"LLM provider request failed: {type(exc).__name__}.") from exc

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderError("LLM provider returned non-JSON HTTP body.") from exc
    if not isinstance(parsed, dict):
        raise ProviderError("Unexpected LLM provider JSON root type.")
    return parsed


def _resolve_api_key(explicit_key: str | None, env_candidates: tuple[str, ...]) -> str:
    if explicit_key and explicit_key.strip():
        return explicit_key.strip()
    for env_name in env_candidates:
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    joined = ", ".join(env_candidates)
    raise ProviderError(f"No API key configured. Set one of: {joined}.")


class OpenAICompatibleProvider:
    """Calls OpenAI Chat Completions API (or any HTTPS OpenAI-compatible endpoint)."""

    def __init__(
        self,
        *,
        model: str = "gpt-4.1-mini",
        api_key: str | None = None,
        endpoint_url: str = "https://api.openai.com/v1/chat/completions",
        timeout_seconds: int = DEFAULT_HTTP_TIMEOUT_SECONDS,
        http_post: HttpPostFn = _default_https_post,
    ) -> None:
        self.provider_name = "openai"
        self.model_name = model
        self._api_key = _resolve_api_key(api_key, ("PRIVWARD_LLM_API_KEY", "OPENAI_API_KEY"))
        self._endpoint_url = endpoint_url
        self._timeout = timeout_seconds
        self._http_post = http_post

    def __repr__(self) -> str:
        return f"OpenAICompatibleProvider(model={self.model_name!r}, api_key='***')"

    def complete_json(self, *, system_prompt: str, user_prompt: str) -> str:
        data = self._http_post(
            self._endpoint_url,
            {"Authorization": f"Bearer {self._api_key}"},
            {
                "model": self.model_name,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            self._timeout,
        )
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("Unexpected OpenAI response shape.") from exc
        if not isinstance(content, str):
            raise ProviderError("OpenAI message content was not a string.")
        return content


class AnthropicProvider:
    """Calls Anthropic Messages API using header-based authentication."""

    def __init__(
        self,
        *,
        model: str = "claude-sonnet-4-5",
        api_key: str | None = None,
        endpoint_url: str = "https://api.anthropic.com/v1/messages",
        timeout_seconds: int = DEFAULT_HTTP_TIMEOUT_SECONDS,
        http_post: HttpPostFn = _default_https_post,
    ) -> None:
        self.provider_name = "anthropic"
        self.model_name = model
        self._api_key = _resolve_api_key(api_key, ("PRIVWARD_LLM_API_KEY", "ANTHROPIC_API_KEY"))
        self._endpoint_url = endpoint_url
        self._timeout = timeout_seconds
        self._http_post = http_post

    def __repr__(self) -> str:
        return f"AnthropicProvider(model={self.model_name!r}, api_key='***')"

    def complete_json(self, *, system_prompt: str, user_prompt: str) -> str:
        data = self._http_post(
            self._endpoint_url,
            {
                "x-api-key": self._api_key,
                "anthropic-version": "2023-06-01",
            },
            {
                "model": self.model_name,
                "max_tokens": 2048,
                "temperature": 0.1,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            },
            self._timeout,
        )
        try:
            text_blocks = [
                blk["text"]
                for blk in data["content"]
                if (
                    isinstance(blk, dict)
                    and blk.get("type") == "text"
                    and isinstance(blk.get("text"), str)
                )
            ]
        except (KeyError, TypeError) as exc:
            raise ProviderError("Unexpected Anthropic response shape.") from exc
        if not text_blocks:
            raise ProviderError("Anthropic response contained no text block.")
        return "\n".join(text_blocks)


class GeminiProvider:
    """Calls Gemini generateContent API using ``x-goog-api-key`` header (never URL query)."""

    def __init__(
        self,
        *,
        model: str = "gemini-2.5-flash",
        api_key: str | None = None,
        base_url: str = "https://generativelanguage.googleapis.com/v1beta/models",
        timeout_seconds: int = DEFAULT_HTTP_TIMEOUT_SECONDS,
        http_post: HttpPostFn = _default_https_post,
    ) -> None:
        self.provider_name = "gemini"
        self.model_name = model
        self._api_key = _resolve_api_key(api_key, ("PRIVWARD_LLM_API_KEY", "GEMINI_API_KEY"))
        self._endpoint_url = f"{base_url.rstrip('/')}/{model}:generateContent"
        self._timeout = timeout_seconds
        self._http_post = http_post

    def __repr__(self) -> str:
        return f"GeminiProvider(model={self.model_name!r}, api_key='***')"

    def complete_json(self, *, system_prompt: str, user_prompt: str) -> str:
        data = self._http_post(
            self._endpoint_url,
            {"x-goog-api-key": self._api_key},
            {
                "systemInstruction": {"parts": [{"text": system_prompt}]},
                "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                "generationConfig": {
                    "temperature": 0.1,
                    "responseMimeType": "application/json",
                },
            },
            self._timeout,
        )
        try:
            text = data["candidates"][0]["content"]["parts"][0]["text"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("Unexpected Gemini response shape.") from exc
        if not isinstance(text, str):
            raise ProviderError("Gemini response text was not a string.")
        return text


def create_provider(
    provider_name: str,
    *,
    model: str | None = None,
    api_key: str | None = None,
    http_post: HttpPostFn = _default_https_post,
) -> LLMProvider:
    """Instantiate a configured BYO-key LLM provider by short name."""
    name = provider_name.strip().lower()
    if name == "openai":
        return OpenAICompatibleProvider(
            model=model or "gpt-4.1-mini", api_key=api_key, http_post=http_post
        )
    if name == "anthropic":
        return AnthropicProvider(
            model=model or "claude-sonnet-4-5", api_key=api_key, http_post=http_post
        )
    if name == "gemini":
        return GeminiProvider(
            model=model or "gemini-2.5-flash", api_key=api_key, http_post=http_post
        )
    raise ProviderError(
        f"Unsupported LLM provider {provider_name!r}. Choose one of: openai, anthropic, gemini."
    )
