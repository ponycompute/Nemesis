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

from pydantic_settings import BaseSettings, SettingsConfigDict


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

    def model_for(self, role: str) -> str:
        if self.model:
            return self.model
        table = MODEL_PROFILES[self.profile]
        return table.get(role, table["default"])


def load_settings(**overrides) -> Settings:
    """Settings from the environment, with ``overrides`` on top.

    An override of None means "not given", so it never hides an environment value.
    """
    return Settings(**{key: value for key, value in overrides.items() if value is not None})
