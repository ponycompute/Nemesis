"""Model gateway.

A thin wrapper over LiteLLM so every agent talks to models the same way,
regardless of provider. Routing (which model a role gets) lives in
``config.MODEL_PROFILES``; this module only performs the call.

Kept deliberately small and synchronous: the orchestration graph is where
concurrency and retries belong, not here.
"""

from __future__ import annotations

import json
from typing import Any

from .config import Settings


class NoReplyError(RuntimeError):
    """The provider answered, but without a usable reply."""


class LLM:
    """Provider-agnostic chat client for a single agent role."""

    def __init__(self, role: str, settings: Settings):
        self.role = role
        self.settings = settings
        self.model = settings.model_for(role)

    def complete(self, system: str, messages: list[dict[str, Any]]) -> str:
        """Return the assistant text for a chat turn.

        ``messages`` is a list of ``{"role": ..., "content": ...}`` dicts in the
        OpenAI chat format that LiteLLM normalizes across providers.
        """
        if self.settings.chatgpt:
            from . import chatgpt

            text, reason = chatgpt.complete(self.model, system, messages)
            return self._checked(text, reason)

        # Imported lazily so the package imports (and tests) without LiteLLM or
        # API keys present. Real calls require ``pip install litellm`` + creds.
        import litellm
        from dotenv import load_dotenv

        # LiteLLM reads provider keys from the environment only, not from ``.env``.
        # Variables that are already set win.
        load_dotenv(".env")

        full = [{"role": "system", "content": system}, *messages]
        options = {}
        if self.settings.temperature is not None:
            options["temperature"] = self.settings.temperature
        model = self.model
        if self.settings.api_base:
            # The prefix selects LiteLLM's OpenAI-compatible client and is not sent. The key
            # is always passed, or LiteLLM would send OPENAI_API_KEY to this endpoint.
            model = f"openai/{model}"
            key = self.settings.api_key
            options["api_base"] = self.settings.api_base
            options["api_key"] = (key and key.get_secret_value()) or "none"
        resp = litellm.completion(model=model, messages=full, **options)
        choice = resp["choices"][0]
        return self._checked(choice["message"]["content"], choice.get("finish_reason"))

    @staticmethod
    def _checked(text: str | None, reason: str | None) -> str:
        # A refusal is a successful response, so without this it would pass for an answer.
        if reason in ("content_filter", "refusal"):
            raise NoReplyError("the provider's safety filter declined the request")
        if not text:
            raise NoReplyError(f"the reply was empty, finish reason: {reason}")
        return text


def json_object(raw: str) -> dict:
    """The JSON object in a model's response; raises ValueError if there is none."""
    data = json.loads(raw[raw.find("{"):raw.rfind("}") + 1])
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    return data


def describe_error(exc: Exception) -> str:
    """One short line for a report about a failed model call."""
    text = " ".join(str(exc).split())
    return f"the model call failed ({type(exc).__name__}: {text[:120]})"


class EchoLLM(LLM):
    """Offline stand-in used in dry-run mode and tests.

    It never contacts a provider; it returns a deterministic, inert response so
    the graph can be exercised end to end without credentials or network.
    """

    def complete(self, system: str, messages: list[dict[str, Any]]) -> str:
        last = messages[-1]["content"] if messages else ""
        return f"[dry-run:{self.role}] acknowledged objective fragment: {last[:120]}"


def make_llm(role: str, settings: Settings) -> LLM:
    return EchoLLM(role, settings) if settings.dry_run else LLM(role, settings)
