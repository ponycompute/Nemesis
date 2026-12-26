"""Signing in to ChatGPT and using its plan, against a stand-in for OpenAI."""

import base64
import hashlib
import json
import os
import stat
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from typer.testing import CliRunner

from nemesis import chatgpt
from nemesis.chatgpt import ChatGPTError
from nemesis.cli import app
from nemesis.config import SettingsError, load_settings
from nemesis.llm import LLM, NoReplyError

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PLAN = "openid email offline_access resource.invoke chatgpt.tokens.use.direct"


def sse(*events):
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)


def said(*parts, end="response.completed", **response):
    deltas = [{"type": "response.output_text.delta", "delta": p} for p in parts]
    return sse(*deltas, {"type": end, "response": response})


class OpenAI:
    """Answers like OpenAI's servers and keeps what it was sent."""

    def __init__(self):
        self.requests = []
        self.scope = PLAN
        self.subject = "user-1"
        self.claims = {}
        self.nonce = self.challenge = None
        self.refresh_error = None
        self.revoke_status = 200
        self.replies = [(200, said("hel", "lo"))]
        self.issued = 0

    def __call__(self, request):
        self.requests.append(request)
        url = str(request.url)
        if url == chatgpt.JWKS_URL:
            key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
            return httpx.Response(200, json={"keys": [{**key, "kid": "k", "alg": "RS256"}]})
        if url == chatgpt.TOKEN_URL:
            return self.tokens({k: v[0] for k, v in parse_qs(request.content.decode()).items()})
        if url == chatgpt.REVOKE_URL:
            return httpx.Response(self.revoke_status)
        if url == f"{chatgpt.API_URL}/models":
            return httpx.Response(200, json={"models": [
                {"slug": "gpt-a", "display_name": "GPT A", "visibility": "list"},
                {"slug": "hidden", "visibility": "hide"},
            ]})
        assert url == f"{chatgpt.API_URL}/responses"
        status, body = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        return httpx.Response(status, text=body)

    def tokens(self, form):
        assert form["resource"] == chatgpt.API_URL
        if form["grant_type"] == "refresh_token" and self.refresh_error:
            return httpx.Response(400, json={"error": self.refresh_error})
        if form["grant_type"] == "authorization_code":
            digest = hashlib.sha256(form["code_verifier"].encode()).digest()
            assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == self.challenge
        self.issued += 1
        now = int(time.time())
        claims = {"iss": chatgpt.ISSUER, "aud": form["client_id"], "sub": self.subject,
                  "email": "op@example.com", "nonce": self.nonce, "iat": now, "exp": now + 60}
        return httpx.Response(200, json={
            "access_token": f"access-{self.issued}", "refresh_token": f"refresh-{self.issued}",
            "expires_in": 3600, "scope": self.scope,
            "id_token": jwt.encode({**claims, **self.claims}, KEY, "RS256", {"kid": "k"}),
        })

    def sent(self, url):
        return [r for r in self.requests if str(r.url) == url]


@pytest.fixture
def openai(monkeypatch, tmp_path):
    server = OpenAI()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(chatgpt, "_paused_until", 0.0)
    monkeypatch.setattr(chatgpt.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(chatgpt, "_http", lambda timeout=30: httpx.Client(
        transport=httpx.MockTransport(server)
    ))
    return server


def sign_in(openai, answer=None, **options):
    """Log in with a browser that follows OpenAI's redirect. Returns what it was asked for."""
    asked = {}

    def browser(url):
        asked.update({k: v[0] for k, v in parse_qs(urlsplit(url).query).items()})
        assert url.startswith(chatgpt.AUTHORIZE_URL + "?")
        openai.nonce, openai.challenge = asked["nonce"], asked["code_challenge"]
        reply = {"code": "c", "state": asked["state"], "client_id": "oaiapp_1"}
        reply.update(answer or {})
        redirect = f"{asked['redirect_uri']}?{urlencode(reply)}"
        threading.Thread(target=httpx.get, args=(redirect,), daemon=True).start()

    chatgpt.login(browser, **{"timeout": 10, **options})
    return asked


def expire():
    data = json.loads(chatgpt.credentials_path().read_text())
    chatgpt._save({**data, "expires_at": time.time()})


# --- signing in -----------------------------------------------------------


def test_first_sign_in_registers_and_the_next_one_reuses_it(openai):
    asked = sign_in(openai)
    assert (asked["client_id"], asked["agent_name_hint"]) == ("dynamic_agent_client", "Nemesis")
    assert asked["redirect_uri"].startswith("http://127.0.0.1:")
    assert chatgpt.account() == {"email": "op@example.com", "plan": True}

    again = sign_in(openai, answer={"client_id": "oaiapp_1"})
    assert again["client_id"] == "oaiapp_1" and "agent_name_hint" not in again
    assert again["ext_agent_host_id"] == asked["ext_agent_host_id"]
    assert again["state"] != asked["state"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_credentials_are_readable_by_the_owner_only(openai):
    sign_in(openai)
    path = chatgpt.credentials_path()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "id_token" not in path.read_text()


@pytest.mark.parametrize("claims", [
    {"nonce": "other"}, {"aud": "other"}, {"iss": "https://example.com"}, {"exp": 1},
])
def test_an_id_token_that_does_not_fit_is_refused(openai, claims):
    openai.claims = claims
    with pytest.raises(ChatGPTError, match="cannot verify"):
        sign_in(openai)
    assert chatgpt.account() is None


def test_an_id_token_signed_by_someone_else_is_refused(openai, monkeypatch):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    encode = jwt.encode
    monkeypatch.setattr(jwt, "encode", lambda claims, key, *a: encode(claims, other, *a))
    with pytest.raises(ChatGPTError, match="cannot verify"):
        sign_in(openai)


@pytest.mark.parametrize(("answer", "message"), [
    ({"error": "access_denied"}, "declined"),
    ({"iss": "https://example.com"}, "did not come from OpenAI"),
    ({"client_id": "dynamic_agent_client"}, "incomplete"),
    ({"state": "guessed"}, "time limit"),
])
def test_other_answers_do_not_reach_the_code_exchange(openai, answer, message):
    with pytest.raises(ChatGPTError, match=message):
        sign_in(openai, answer, timeout=0.5 if "state" in answer else 10)
    assert not openai.sent(chatgpt.TOKEN_URL)


def test_another_account_cannot_replace_the_one_signed_in(openai):
    sign_in(openai)
    openai.subject = "user-2"
    with pytest.raises(ChatGPTError, match="another ChatGPT account"):
        sign_in(openai)
    with pytest.raises(ChatGPTError, match="sign out first"):
        sign_in(openai, new_account=True)
    chatgpt.logout()
    asked = sign_in(openai, answer={"client_id": "oaiapp_2"}, new_account=True)
    assert asked["client_id"] == "dynamic_agent_client"


def test_without_consent_the_plan_is_not_used_until_it_is_given(openai):
    openai.scope = "openid email offline_access"
    sign_in(openai)
    with pytest.raises(ChatGPTError, match="may not use your ChatGPT plan"):
        chatgpt.complete("gpt-a", "s", [])
    assert not openai.sent(f"{chatgpt.API_URL}/responses")
    openai.scope = PLAN
    assert sign_in(openai)["prompt"] == "consent"
    assert chatgpt.account()["plan"]


@pytest.mark.parametrize(("status", "confirmed"), [(200, True), (503, False)])
def test_signing_out_revokes_and_deletes_the_tokens(openai, status, confirmed):
    sign_in(openai)
    openai.revoke_status = status
    assert chatgpt.logout() is confirmed
    assert b"token=refresh-1" in openai.sent(chatgpt.REVOKE_URL)[0].content
    assert "refresh-1" not in chatgpt.credentials_path().read_text()
    assert chatgpt.account() is None


# --- using the plan -------------------------------------------------------


def settings():
    return load_settings(chatgpt=True, model="gpt-a")


def test_a_model_call_uses_the_plan_and_no_api_key(openai, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-paid")
    sign_in(openai)
    messages = [{"role": "user", "content": "hi"}]
    assert LLM("recon", settings()).complete("be brief", messages) == "hello"
    [request] = openai.sent(f"{chatgpt.API_URL}/responses")
    assert request.headers["authorization"] == "Bearer access-1"
    assert json.loads(request.content) == {
        "model": "gpt-a", "instructions": "be brief", "input": messages,
        "store": False, "stream": True,
    }


def test_an_expiring_token_is_renewed_once_and_replaced(openai):
    sign_in(openai)
    expire()
    assert chatgpt.access_token() == chatgpt.access_token() == "access-2"
    assert b"refresh_token=refresh-1" in openai.sent(chatgpt.TOKEN_URL)[-1].content
    assert "refresh-2" in chatgpt.credentials_path().read_text()


@pytest.mark.parametrize(("error", "signed_in"), [("invalid_grant", False), ("busy", True)])
def test_only_a_final_refresh_error_ends_the_sign_in(openai, error, signed_in):
    sign_in(openai)
    expire()
    openai.refresh_error = error
    with pytest.raises(ChatGPTError):
        chatgpt.access_token()
    assert (chatgpt.account() is not None) is signed_in


def test_a_refusal_or_a_partial_reply_is_not_an_answer(openai):
    sign_in(openai)
    llm = LLM("recon", settings())
    refusal = sse({"type": "response.refusal.delta", "delta": "no"},
                  {"type": "response.completed", "response": {}})
    filtered = said("par", end="response.incomplete",
                    incomplete_details={"reason": "content_filter"})
    for body in (refusal, filtered):
        openai.replies = [(200, body)]
        with pytest.raises(NoReplyError, match="safety filter"):
            llm.complete("s", [])
    openai.replies = [(200, sse({"type": "response.output_text.delta", "delta": "par"}))]
    with pytest.raises(ChatGPTError, match="cut off"):
        llm.complete("s", [])


@pytest.mark.parametrize("reply", [
    (429, json.dumps({"error": {"code": "subscription_sharing_usage_limit_exceeded"}})),
    (200, said(end="response.failed",
               error={"code": "subscription_sharing_usage_limit_exceeded"})),
])
def test_requests_pause_once_the_usage_limit_is_reached(openai, reply):
    sign_in(openai)
    openai.replies = [reply]
    for _ in range(3):
        with pytest.raises(ChatGPTError, match="usage limit was reached"):
            chatgpt.complete("gpt-a", "s", [])
    assert len(openai.sent(f"{chatgpt.API_URL}/responses")) == 1


def test_a_temporary_failure_is_retried_a_few_times(openai):
    sign_in(openai)
    down = (503, json.dumps({"detail": "busy"}))
    openai.replies = [down, down, (200, said("ok"))]
    assert chatgpt.complete("gpt-a", "s", []) == ("ok", "stop")
    openai.replies = [down]
    with pytest.raises(ChatGPTError, match="temporarily"):
        chatgpt.complete("gpt-a", "s", [])
    assert len(openai.sent(f"{chatgpt.API_URL}/responses")) == 6


# --- settings and commands ------------------------------------------------


@pytest.mark.parametrize(("extra", "message"), [
    ({}, "NEMESIS_MODEL"),
    ({"model": "m", "api_base": "http://127.0.0.1:1/v1"}, "cannot be used together"),
    ({"model": "m", "temperature": 0.2}, "NEMESIS_TEMPERATURE"),
])
def test_settings_that_cannot_work_with_the_plan_are_refused(extra, message):
    with pytest.raises(SettingsError, match=message):
        load_settings(chatgpt=True, **extra)


def test_commands(openai, monkeypatch, tmp_path):
    def nemesis(*args):
        return CliRunner().invoke(app, list(args))

    roe = tmp_path / "roe.yaml"
    roe.write_text("engagement: t\noperator: t\nin_scope: [a.example.com]\n")
    monkeypatch.setenv("NEMESIS_CHATGPT", "true")
    monkeypatch.setenv("NEMESIS_MODEL", "gpt-a")
    run = nemesis("run", "--roe", str(roe), "--objective", "o", "--yes",
                  "--out", str(tmp_path / "r.md"))
    assert run.exit_code == 2 and "nemesis chatgpt login" in run.output

    assert nemesis("chatgpt", "status").exit_code == 1
    sign_in(openai)
    assert "op@example.com" in nemesis("chatgpt", "status").output
    listed = nemesis("chatgpt", "models").output
    assert "gpt-a  (GPT A)" in listed and "hidden" not in listed
    assert "Signed out." in nemesis("chatgpt", "logout").output
