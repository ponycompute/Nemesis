"""What is sent to the model provider."""

import litellm
import pytest

from nemesis.config import MODEL_PROFILES, load_settings
from nemesis.llm import LLM


@pytest.fixture
def sent(monkeypatch):
    calls = []

    def completion(**kwargs):
        calls.append(kwargs)
        return {"choices": [{"message": {"content": "ok"}}]}

    monkeypatch.setattr(litellm, "completion", completion)
    return calls


def test_temperature_is_sent_only_when_set(sent):
    LLM("recon", load_settings()).complete("s", [])
    LLM("recon", load_settings(temperature=0.0)).complete("s", [])
    assert "temperature" not in sent[0]
    assert sent[1]["temperature"] == 0.0


def test_model_setting_overrides_every_role(monkeypatch):
    monkeypatch.setenv("NEMESIS_MODEL", "ollama_chat/test")
    settings = load_settings()
    assert {settings.model_for(r) for r in MODEL_PROFILES[settings.profile]} == {
        "ollama_chat/test"
    }


@pytest.mark.parametrize("model", sorted({m for t in MODEL_PROFILES.values() for m in t.values()}))
def test_default_models_accept_what_is_sent(model):
    """LiteLLM raises here for a parameter that the model refuses."""
    settings = load_settings()
    options = {} if settings.temperature is None else {"temperature": settings.temperature}
    litellm.get_optional_params(model=model, custom_llm_provider="anthropic", **options)
