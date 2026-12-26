"""Model gateway.

A thin wrapper over LiteLLM so every agent talks to models the same way,
regardless of provider. Routing (which model a role gets) lives in
``config.MODEL_PROFILES``; this module only performs the call.

Kept deliberately small and synchronous: the orchestration graph is where
concurrency and retries belong, not here.
"""

from __future__ import annotations

from typing import Any

from .config import Settings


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
        # Imported lazily so the package imports (and tests) without LiteLLM or
        # API keys present. Real calls require ``pip install litellm`` + creds.
        import litellm

        full = [{"role": "system", "content": system}, *messages]
        options = {}
        if self.settings.temperature is not None:
            options["temperature"] = self.settings.temperature
        resp = litellm.completion(model=self.model, messages=full, **options)
        return resp["choices"][0]["message"]["content"] or ""


def describe_error(exc: Exception) -> str:
    """One short line for a report about a failed model call."""
    text = " ".join(str(exc).split())
    return f"the model call failed ({type(exc).__name__}: {text[:200]})"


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
