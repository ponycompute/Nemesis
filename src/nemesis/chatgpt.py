"""Model calls on the operator's ChatGPT plan.

Implements OpenAI's "Sign in with ChatGPT" for open-source apps, which is in preview:
https://developers.openai.com/siwc/token-sharing-open-source

The operator signs in with their browser and may allow Nemesis to use their plan. Nemesis
then holds its own credentials, which the operator can limit or revoke in ChatGPT's
settings. It never reads the credentials of another tool, such as Codex.

The credentials are sent only to the two OpenAI hosts below, which no setting can change.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
from filelock import FileLock

ISSUER = "https://auth.openai.com"
AUTHORIZE_URL = f"{ISSUER}/api/accounts/authorize"
TOKEN_URL = f"{ISSUER}/api/accounts/oauth/token"
REVOKE_URL = f"{ISSUER}/api/accounts/oauth/revoke"
JWKS_URL = f"{ISSUER}/.well-known/jwks.json"
API_URL = "https://api.openai.com/v1"
USAGE_URL = "https://chatgpt.com/settings/usage"

# Registers Nemesis for the account that signs in. OpenAI answers with the client ID to use.
_NEW_CLIENT = "dynamic_agent_client"
_PLAN_SCOPE = "chatgpt.tokens.use.direct"
_SCOPES = f"openid profile email offline_access resource.invoke {_PLAN_SCOPE}"
_CALLBACK = "/auth/callback"
_TOKENS = ("access_token", "refresh_token", "expires_at", "scopes")

# Errors that no retry can fix: these refresh tokens are spent or revoked.
_SIGNED_OUT = {
    "invalid_grant", "invalid_refresh_token", "token_expired", "refresh_token_expired",
    "refresh_token_invalidated", "refresh_token_reused",
}
_TEMPORARY = {"subscription_sharing_usage_unavailable", "subscription_sharing_user_unavailable"}
_LIMIT = "subscription_sharing_usage_limit_exceeded"
_RETRY_DELAYS = (2, 8)  # seconds
_LIMIT_PAUSE = 300  # seconds without new requests after the plan's limit was reached

_SIGN_IN = "run 'nemesis chatgpt login'"


class ChatGPTError(RuntimeError):
    """Signing in or a model call failed. The message is for the operator, without secrets."""

    def __init__(self, message: str, code: str = ""):
        super().__init__(message)
        self.code = code  # OpenAI's, if it gave one


class _Temporary(ChatGPTError):
    """Worth another try."""


def _http(timeout: float = 30) -> httpx.Client:
    # Redirects stay off, so credentials cannot follow one to another host.
    return httpx.Client(timeout=timeout, follow_redirects=False)


# --- the stored account ---------------------------------------------------


def credentials_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / "nemesis" / "chatgpt.json"


def _lock() -> FileLock:
    """Refresh tokens work once, so only one process at a time may use and replace them."""
    path = credentials_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return FileLock(path.with_suffix(".lock"), timeout=60)


def _load() -> dict[str, Any]:
    path = credentials_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        data = None
    if not isinstance(data, dict):
        raise ChatGPTError(f"cannot read {path}; delete it and {_SIGN_IN}")
    return data


def _save(account: dict[str, Any]) -> None:
    path = credentials_path()
    # mkstemp makes the file readable by its owner only.
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".chatgpt-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(account, file, indent=2)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _with_tokens(account: dict[str, Any], reply: dict[str, Any]) -> dict[str, Any]:
    """The account with the tokens of a reply. They belong together, so all are replaced."""
    access, refresh = reply.get("access_token"), reply.get("refresh_token")
    if not access or not refresh:
        raise ChatGPTError("OpenAI's reply had no tokens")
    scope = reply.get("scope")
    return {
        **account,
        "access_token": access,
        "refresh_token": refresh,
        "expires_at": time.time() + float(reply.get("expires_in") or 3600),
        "scopes": scope.split() if scope else account.get("scopes", []),
    }


def account() -> dict[str, Any] | None:
    """Who is signed in: ``email`` and whether the plan may be used (``plan``)."""
    data = _load()
    if not data.get("refresh_token"):
        return None
    return {"email": data.get("email", ""), "plan": _PLAN_SCOPE in data.get("scopes", [])}


def require_plan() -> dict[str, Any]:
    """The signed-in account; raises if model calls could not use its plan."""
    signed_in = account()
    if signed_in is None:
        raise ChatGPTError(f"not signed in to ChatGPT; {_SIGN_IN}")
    if not signed_in["plan"]:
        raise ChatGPTError(f"Nemesis may not use your ChatGPT plan; {_SIGN_IN} to allow it")
    return signed_in


# --- signing in and out ---------------------------------------------------


def _error_code(reply: httpx.Response) -> str:
    """The machine-readable code of an error reply, which has several shapes."""
    try:
        error = reply.json().get("error")
    except (ValueError, AttributeError):
        return ""
    code = error.get("code") if isinstance(error, dict) else error
    return code if isinstance(code, str) else ""


def _token_request(form: dict[str, str]) -> dict[str, Any]:
    try:
        with _http() as http:
            reply = http.post(TOKEN_URL, data={**form, "resource": API_URL})
    except httpx.HTTPError as exc:
        raise ChatGPTError(f"cannot reach OpenAI ({type(exc).__name__})") from None
    if reply.status_code != 200:
        code = _error_code(reply)
        raise ChatGPTError(f"OpenAI refused the sign-in ({code or reply.status_code})", code)
    try:
        return dict(reply.json())
    except (TypeError, ValueError):
        raise ChatGPTError("OpenAI's reply was not readable") from None


def _verified_claims(id_token: str, client_id: str, nonce: str) -> dict[str, Any]:
    try:
        with _http() as http:
            keys = jwt.PyJWKSet.from_dict(http.get(JWKS_URL).raise_for_status().json())
        key = keys[jwt.get_unverified_header(id_token)["kid"]]
        claims = jwt.decode(
            id_token, key.key, algorithms=["RS256"], audience=client_id, issuer=ISSUER, leeway=60,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except (httpx.HTTPError, jwt.PyJWTError, KeyError, ValueError) as exc:
        raise ChatGPTError(f"cannot verify who signed in ({type(exc).__name__})") from None
    if not hmac.compare_digest(str(claims.get("nonce", "")), nonce):
        raise ChatGPTError("cannot verify who signed in (wrong nonce)")
    return claims


class _Callback(HTTPServer):
    """Receives the browser's redirect on this machine only."""

    def __init__(self, port: int, state: str):
        self.state = state
        self.result: dict[str, str] | None = None
        super().__init__(("127.0.0.1", port), _CallbackHandler)

    def handle_error(self, request, client_address) -> None:
        """A dropped connection is not worth a traceback."""


class _CallbackHandler(BaseHTTPRequestHandler):
    server: _Callback
    timeout = 10  # so that an idle connection cannot block the redirect

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        query = {name: values[0] for name, values in parse_qs(url.query).items()}
        # Anything on this machine can connect. Only OpenAI's answer knows the state.
        if url.path != _CALLBACK or not hmac.compare_digest(
            query.get("state", "").encode(), self.server.state.encode()
        ):
            self.send_error(404)
            return
        self.server.result = query
        text = "Sign-in was not completed." if "error" in query else "Almost done."
        body = f"<!doctype html><title>Nemesis</title><p>{escape(text)} Return to Nemesis."
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, format: str, *args: Any) -> None:
        """The request line holds the authorization code, so it is not logged."""


def login(
    show: Callable[[str], None], *, new_account: bool = False, port: int = 0, timeout: float = 300
) -> dict[str, Any]:
    """Sign in through the browser. ``show`` gets the address to open there.

    Signing in again renews the same registration. ``new_account`` makes a new one, for
    another ChatGPT account or workspace.
    """
    with _lock():
        old = _load()
        if "host_id" not in old:
            old["host_id"] = f"urn:uuid:{uuid.uuid4()}"  # must exist before the first sign-in
            _save(old)
    if new_account and old.get("refresh_token"):
        raise ChatGPTError("sign out first with 'nemesis chatgpt logout'")
    client_id = None if new_account else old.get("client_id")

    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    try:
        server = _Callback(port, state)
    except OSError as exc:
        raise ChatGPTError(f"cannot listen on 127.0.0.1:{port} ({exc.strerror})") from None
    with server:
        redirect = f"http://127.0.0.1:{server.server_port}{_CALLBACK}"
        query = {
            "client_id": client_id or _NEW_CLIENT,
            "ext_agent_host_id": old["host_id"],
            "response_type": "code",
            "redirect_uri": redirect,
            "scope": _SCOPES,
            "resource": API_URL,
            "state": state,
            "nonce": nonce,
            "code_challenge_method": "S256",
            "code_challenge": challenge.rstrip(b"=").decode(),
        }
        if not client_id:
            query["agent_name_hint"] = "Nemesis"
        elif _PLAN_SCOPE not in old.get("scopes", [_PLAN_SCOPE]):
            query["prompt"] = "consent"  # it was declined before, so ask again
        show(f"{AUTHORIZE_URL}?{urlencode(query)}")

        deadline = time.monotonic() + timeout
        while server.result is None:
            server.timeout = deadline - time.monotonic()
            if server.timeout <= 0:
                raise ChatGPTError("nobody signed in within the time limit")
            server.handle_request()
        result = server.result

    if result.get("iss", ISSUER) != ISSUER:
        raise ChatGPTError("the answer did not come from OpenAI")
    if "error" in result:
        declined = result["error"] == "access_denied"
        raise ChatGPTError("sign-in was declined" if declined else "OpenAI reported an error")
    issued = result.get("client_id") or client_id
    if not issued or issued == _NEW_CLIENT or not result.get("code"):
        raise ChatGPTError("OpenAI's answer was incomplete")
    if client_id and issued != client_id:
        raise ChatGPTError("OpenAI answered for another registration")

    reply = _token_request({
        "grant_type": "authorization_code", "client_id": issued, "code": result["code"],
        "code_verifier": verifier, "redirect_uri": redirect,
    })
    claims = _verified_claims(str(reply.get("id_token", "")), issued, nonce)
    if client_id and old.get("subject") != claims["sub"]:
        raise ChatGPTError(
            "that is another ChatGPT account; sign out, then use 'login --new-account'"
        )
    granted = {"host_id": old["host_id"], "client_id": issued, "subject": claims["sub"],
               "email": str(claims.get("email", ""))}
    with _lock():
        _save(_with_tokens(granted, {"scope": "", **reply}))
    return account() or {}


def logout() -> bool:
    """Forget the tokens. Returns whether OpenAI confirmed that they no longer work."""
    with _lock():
        data = _load()
        token = data.get("refresh_token")
        if not token:
            return True
        form = {"token": token, "token_type_hint": "refresh_token",
                "client_id": data["client_id"]}
        revoked = False
        for delay in (*_RETRY_DELAYS, None):
            try:
                with _http() as http:
                    status = http.post(REVOKE_URL, data=form).status_code
            except httpx.HTTPError:
                status = 503
            revoked = status == 200
            if status < 500 or delay is None:
                break
            time.sleep(delay)
        # The registration stays, so that signing in again does not make another one.
        _save({name: value for name, value in data.items() if name not in _TOKENS})
    return revoked


def access_token() -> str:
    """A valid access token, renewed first if it is about to expire."""
    with _lock():
        require_plan()
        data = _load()
        if data["expires_at"] - time.time() > 120:
            return data["access_token"]
        try:
            reply = _token_request({
                "grant_type": "refresh_token", "client_id": data["client_id"],
                "refresh_token": data["refresh_token"],
            })
        except ChatGPTError as exc:
            if exc.code not in _SIGNED_OUT:
                raise
            _save({name: value for name, value in data.items() if name not in _TOKENS})
            raise ChatGPTError(f"your ChatGPT sign-in has ended; {_SIGN_IN}") from None
        data = _with_tokens(data, reply)
        _save(data)
        return data["access_token"]


# --- using the plan -------------------------------------------------------


def models() -> list[dict[str, str]]:
    """The models the account may use, as ``slug`` and ``display_name``, best first."""
    headers = {"Authorization": f"Bearer {access_token()}"}
    try:
        with _http() as http:
            reply = http.get(f"{API_URL}/models", headers=headers)
    except httpx.HTTPError as exc:
        raise ChatGPTError(f"cannot reach OpenAI ({type(exc).__name__})") from None
    if reply.status_code != 200:
        raise _refused(_error_code(reply), reply.status_code)
    return [
        {"slug": m["slug"], "display_name": m.get("display_name") or m["slug"]}
        for m in reply.json().get("models", []) if m.get("visibility") == "list"
    ]


_paused_until = 0.0


def _refused(code: str, status: int | str) -> ChatGPTError:
    global _paused_until
    if code == _LIMIT:
        _paused_until = time.monotonic() + _LIMIT_PAUSE
        return ChatGPTError(f"your ChatGPT usage limit was reached, see {USAGE_URL}")
    if code == "subscription_sharing_user_not_eligible":
        return ChatGPTError("this ChatGPT account or workspace may not use its plan here")
    if code in _TEMPORARY or status == 503:
        return _Temporary("ChatGPT plan usage is temporarily unavailable")
    return ChatGPTError(f"OpenAI refused the request ({code or status})")


def complete(model: str, system: str, messages: list[dict[str, Any]]) -> tuple[str, str]:
    """The reply to a chat turn, and why it ended: ``stop``, ``refusal`` or a limit."""
    if time.monotonic() < _paused_until:
        raise ChatGPTError(f"your ChatGPT usage limit was reached, see {USAGE_URL}")
    body = {
        "model": model,
        "instructions": system,
        "input": [{"role": m["role"], "content": m["content"]} for m in messages],
        "store": False,  # both are required on this route
        "stream": True,
    }
    for delay in _RETRY_DELAYS:
        try:
            return _respond(body)
        except _Temporary:
            time.sleep(delay)
    return _respond(body)


def _respond(body: dict[str, Any]) -> tuple[str, str]:
    headers = {"Authorization": f"Bearer {access_token()}"}
    text, refused = [], False
    try:
        with _http(timeout=300) as http, http.stream(
            "POST", f"{API_URL}/responses", json=body, headers=headers
        ) as reply:
            if reply.status_code != 200:
                reply.read()
                raise _refused(_error_code(reply), reply.status_code)
            for event in _events(reply):
                kind = event.get("type")
                response = event.get("response") or {}
                if kind == "response.output_text.delta":
                    text.append(event.get("delta", ""))
                elif kind == "response.refusal.delta":
                    refused = True
                elif kind == "response.completed":
                    return "".join(text), "refusal" if refused else "stop"
                elif kind == "response.incomplete":
                    details = response.get("incomplete_details") or {}
                    return "".join(text), str(details.get("reason") or "incomplete")
                elif kind == "response.failed":
                    raise _refused(str((response.get("error") or {}).get("code") or ""), "failed")
                elif kind == "error":
                    error = event.get("error") or event
                    raise _refused(str(error.get("code") or ""), "error")
    except httpx.HTTPError as exc:
        raise ChatGPTError(f"the connection to OpenAI failed ({type(exc).__name__})") from None
    raise ChatGPTError("OpenAI's reply was cut off")


def _events(reply: httpx.Response) -> Iterator[dict[str, Any]]:
    """The JSON objects of a server-sent event stream."""
    data: list[str] = []
    for line in reply.iter_lines():
        if line.startswith("data:"):
            data.append(line[5:].strip())
        elif not line and data:
            try:
                event = json.loads("\n".join(data))
            except ValueError:
                event = None
            data = []
            if isinstance(event, dict):
                yield event
