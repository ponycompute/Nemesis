"""What is sent to the model provider."""

import os

import litellm
import pytest
from typer.testing import CliRunner

from nemesis.cli import app
from nemesis.config import MODEL_PROFILES, SettingsError, load_settings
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


ENDPOINT = "http://127.0.0.1:8645/v1"


@pytest.mark.parametrize(("key", "sent_key"), [(None, "none"), ("", "none"), ("k", "k")])
def test_a_custom_endpoint_never_gets_another_providers_key(sent, monkeypatch, key, sent_key):
    monkeypatch.setenv("OPENAI_API_KEY", "openai-secret")
    settings = load_settings(api_base=ENDPOINT, api_key=key, model="vendor/some-model")
    LLM("recon", settings).complete("s", [])
    assert sent[0]["api_base"] == ENDPOINT
    assert sent[0]["api_key"] == sent_key
    assert sent[0]["model"] == "openai/vendor/some-model"


def test_providers_are_called_as_before_without_an_endpoint(sent, monkeypatch):
    monkeypatch.setenv("NEMESIS_API_BASE", "")  # as an unfilled line in .env leaves it
    LLM("recon", load_settings(model="ollama_chat/test")).complete("s", [])
    assert sent[0]["model"] == "ollama_chat/test"
    assert not {"api_base", "api_key"} & sent[0].keys()


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"api_base": ENDPOINT}, "needs NEMESIS_MODEL"),
        ({"api_base": "127.0.0.1:8645", "model": "m"}, "must be an http"),
        ({"api_base": "http://user:hunter2@h/v1", "model": "m"}, "without credentials"),
        ({"api_key": "hunter2"}, "only applies to NEMESIS_API_BASE"),
        ({"max_steps": "many"}, "max_steps"),
    ],
)
def test_incomplete_settings_are_explained_without_quoting_secrets(options, message):
    with pytest.raises(SettingsError, match=message) as error:
        load_settings(**options)
    assert "hunter2" not in str(error.value)


def test_cli_reports_invalid_settings_instead_of_a_traceback(monkeypatch, tmp_path):
    monkeypatch.setenv("NEMESIS_API_BASE", ENDPOINT)
    roe = tmp_path / "roe.yaml"
    roe.write_text("engagement: t\noperator: t\nin_scope: [app.example.com]\n")
    args = ["run", f"--roe={roe}", "--objective=x", "--yes", f"--out={tmp_path / 'r.md'}"]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    assert "Invalid settings: NEMESIS_API_BASE needs NEMESIS_MODEL" in result.output
