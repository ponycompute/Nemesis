"""What is sent to the model provider."""

import os

import litellm
import pytest

from nemesis.config import MODEL_PROFILES, load_settings
from nemesis.llm import LLM, NoReplyError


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


def test_provider_key_is_read_from_dotenv(sent, monkeypatch, tmp_path):
    monkeypatch.setattr(os, "environ", {"SET_KEY": "from-env"})
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("PROVIDER_KEY=from-file\nSET_KEY=from-file\n")
    LLM("recon", load_settings()).complete("s", [])
    assert os.environ["PROVIDER_KEY"] == "from-file"
    assert os.environ["SET_KEY"] == "from-env"


@pytest.mark.parametrize(
    ("finish_reason", "content", "message"),
    [
        ("content_filter", None, "safety filter"),
        ("content_filter", "partial", "safety filter"),
        ("length", None, "length"),
    ],
)
def test_a_response_without_a_reply_is_an_error(monkeypatch, finish_reason, content, message):
    response = litellm.ModelResponse(
        choices=[{"finish_reason": finish_reason, "message": {"content": content}}]
    )
    monkeypatch.setattr(litellm, "completion", lambda **_: response)
    with pytest.raises(NoReplyError, match=message):
        LLM("recon", load_settings()).complete("s", [])
