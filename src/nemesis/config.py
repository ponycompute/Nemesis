"""Runtime configuration and model profiles.

Configuration is layered: environment variables (and an optional ``.env`` file)
provide credentials and defaults, while model *profiles* map each agent role to a
concrete model. This mirrors how production red-team frameworks route cheaper
models to high-volume agents (recon) and stronger models to reasoning-heavy ones
(orchestrator, exploitation).
"""

from __future__ import annotations

from enum import Enum
from typing import Literal
from urllib.parse import urlsplit

from pydantic import SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class SettingsError(ValueError):
    """The settings are invalid. The message is written for the operator."""


class Profile(str, Enum):
    """Model cost/quality profiles."""

    ECO = "eco"    # cheapest tier for recon, strongest for every other agent
    MAX = "max"    # every agent on the strongest tier
    TEST = "test"  # every agent on the cheapest tier (for CI / dry runs)


# Role -> model for each profile. Model strings are LiteLLM identifiers, so any
# provider LiteLLM supports (Anthropic, OpenAI, Gemini, Ollama, ...) works here.
# Newer models may decline vulnerability-validation prompts (their safety filter), which
# leaves those decisions to the deterministic fallback. Check with a live run before changing it.
_STRONG = "claude-opus-4-8"
_CHEAP = "claude-haiku-4-5"

MODEL_PROFILES: dict[Profile, dict[str, str]] = {
    Profile.ECO: {
        "orchestrator": _STRONG,
        "recon": _CHEAP,
        "exploit": _STRONG,
        "attack": _STRONG,
        "verify": _STRONG,
        "post_exploit": _STRONG,
        "reporter": _STRONG,
        "default": _STRONG,
    },
    Profile.MAX: {role: _STRONG for role in
                  ("orchestrator", "recon", "exploit", "attack", "verify", "post_exploit",
                   "reporter", "default")},
    Profile.TEST: {role: _CHEAP for role in
                   ("orchestrator", "recon", "exploit", "attack", "verify", "post_exploit",
                    "reporter", "default")},
}


class Settings(BaseSettings):
    """Process-wide settings, read from the environment / ``.env``."""

    model_config = SettingsConfigDict(env_prefix="NEMESIS_", env_file=".env", extra="ignore")

    profile: Profile = Profile.ECO
    # One LiteLLM model for every role, e.g. "ollama_chat/qwen3". None => the profile's.
    model: str | None = None
    # An OpenAI-compatible endpoint to send every model call to, instead of the provider
    # LiteLLM would pick. ``model`` is then the name that endpoint uses.
    api_base: str | None = None
    api_key: SecretStr | None = None  # for api_base only; many local endpoints need none

    # Send every model call to OpenAI on the operator's ChatGPT plan, after
    # ``nemesis chatgpt login``. ``model`` is then the name of one of that account's models.
    chatgpt: bool = False

    # Tool catalog (YAML). None => the catalog bundled with the package.
    catalog_path: str | None = None

    # Execution
    sandbox_container: str = "nemesis-sandbox"
    egress_container: str = "nemesis-egress"  # firewall the sandbox sits behind
    sandbox_image: str = "nemesis/sandbox:latest"
    command_timeout: int = 300  # seconds per sandboxed command
    dry_run: bool = False       # when True, commands are logged, never executed

    # Orchestration guardrails
    max_steps: int = 40         # hard cap on autonomous agent steps per objective
    max_commands: int = 40      # hard cap on commands per objective
    # Stored per command, as its start and end (evidence is still read in full).
    max_output_chars: int = 4000
    # Planning strategy: "sequential" (deterministic: every permitted check) or
    # "model" (LLM chooses the next phase and check, bounded by the RoE gate and caps).
    planner: Literal["sequential", "model"] = "sequential"

    # Opt-in attack mode: a free shell inside the sandbox and an iterative web
    # attack loop. It still needs an RoE with allow_exploitation: true and
    # max_intrusiveness >= 4; the scope is enforced by the egress firewall.
    attack_mode: bool = False
    # Wall-clock seconds for the attack loop and verification (0 = no time limit).
    # The last quarter is kept for verification.
    attack_time_budget: int = 1800

    # Sampling temperature. None => not sent, because many models refuse the parameter.
    temperature: float | None = None

    @field_validator("api_base")
    @classmethod
    def _http_url(cls, value: str | None) -> str | None:
        if not value:
            return None
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
            raise ValueError(
                "NEMESIS_API_BASE must be an http(s) URL without credentials, "
                "such as http://127.0.0.1:8645/v1"
            )
        return value

    @model_validator(mode="after")
    def _endpoint_is_complete(self) -> Settings:
        if self.chatgpt:
            if self.api_base:
                raise ValueError("NEMESIS_CHATGPT and NEMESIS_API_BASE cannot be used together")
            if not self.model:
                raise ValueError(
                    "NEMESIS_CHATGPT needs NEMESIS_MODEL; 'nemesis chatgpt models' lists yours"
                )
            if self.temperature is not None:
                raise ValueError("NEMESIS_TEMPERATURE is not supported with NEMESIS_CHATGPT")
        # The profiles name Anthropic models, which another endpoint need not have.
        if self.api_base and not self.model:
            raise ValueError("NEMESIS_API_BASE needs NEMESIS_MODEL, the model's name there")
        # Without this, the key would be ignored and another one used.
        if self.api_key and self.api_key.get_secret_value() and not self.api_base:
            raise ValueError(
                "NEMESIS_API_KEY only applies to NEMESIS_API_BASE. For a provider, set its own "
                "variable, such as ANTHROPIC_API_KEY"
            )
        return self

    def model_for(self, role: str) -> str:
        if self.model:
            return self.model
        table = MODEL_PROFILES[self.profile]
        return table.get(role, table["default"])


def load_settings(**overrides) -> Settings:
    """Settings from the environment, with ``overrides`` on top.

    An override of None means "not given", so it never hides an environment value.
    """
    try:
        return Settings(**{key: value for key, value in overrides.items() if value is not None})
    except ValidationError as exc:
        # Not str(exc), which quotes the values, a key included.
        raise SettingsError("; ".join(
            e["msg"].removeprefix("Value error, ") if e["type"] == "value_error"
            else f"{'.'.join(map(str, e['loc']))}: {e['msg']}"
            for e in exc.errors()
        )) from None
