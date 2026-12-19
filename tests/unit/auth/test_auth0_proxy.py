from types import SimpleNamespace
from urllib.parse import parse_qs
from urllib.parse import urlparse

import pytest
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.provider import AuthorizationParams
from mcp.server.auth.provider import TokenError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from postgres_mcp.auth.auth0_proxy import Auth0ProxyProvider

ISSUER = "https://example.us.auth0.com"


class FakeResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload
        self.is_success = 200 <= status_code < 300
        self.text = str(payload)

    def json(self):
        return self._payload

    def raise_for_status(self):
        if not self.is_success:
            raise RuntimeError(f"HTTP {self.status_code}")


def fake_auth0(monkeypatch, responses):
    """Replace httpx.AsyncClient with one that returns the given responses in order and records requests."""
    requests = []

    class FakeAsyncClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def post(self, url, json):
            requests.append((url, json))
            return responses.pop(0)

    monkeypatch.setattr("postgres_mcp.auth.auth0_proxy.httpx.AsyncClient", FakeAsyncClient)
    return requests


@pytest.fixture
def provider(monkeypatch):
    p = Auth0ProxyProvider(
        issuer_url=ISSUER,
        audience="https://postgres-mcp",
        client_id="proxy-client",
        client_secret="proxy-secret",
        callback_url="https://mcp.example.com/oauth/callback",
        required_scopes=["mcp:use"],
    )
    monkeypatch.setattr(
        p,
        "_decode_jwt",
        lambda token: AccessToken(token=token, client_id="proxy-client", scopes=["mcp:use"], expires_at=9_999_999_999),
    )
    return p


@pytest.fixture
def client():
    return OAuthClientInformationFull(client_id="claude", redirect_uris=[AnyUrl("https://claude.example/callback")])


async def authorize(provider, client):
    params = AuthorizationParams(
        state="client-state",
        scopes=["mcp:use"],
        code_challenge="challenge",
        redirect_uri=AnyUrl("https://claude.example/callback"),
        redirect_uri_provided_explicitly=True,
        resource=None,
    )
    url = await provider.authorize(client, params)
    return parse_qs(urlparse(url).query)


async def sign_in(provider, client, monkeypatch, auth0_tokens):
    """Run authorize, the Auth0 callback and the code exchange; return the token Claude receives."""
    query = await authorize(provider, client)
    fake_auth0(monkeypatch, [FakeResponse(200, auth0_tokens)])
    redirect = await provider.handle_callback(code="auth0-code", state=query["state"][0])
    our_code = parse_qs(urlparse(redirect).query)["code"][0]
    code = await provider.load_authorization_code(client, our_code)
    return await provider.exchange_authorization_code(client, code)


@pytest.mark.asyncio
async def test_authorize_requests_offline_access_from_auth0(provider, client):
    query = await authorize(provider, client)

    assert set(query["scope"][0].split()) == {"openid", "offline_access", "mcp:use"}
    pending = provider._pending[query["state"][0]]
    assert "offline_access" not in pending.scopes


@pytest.mark.asyncio
async def test_code_exchange_returns_refresh_token_and_real_expiry(provider, client, monkeypatch):
    token = await sign_in(provider, client, monkeypatch, {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 86400})

    assert token.access_token == "at-1"
    assert token.refresh_token == "rt-1"
    assert token.expires_in == 86400
    assert token.scope == "mcp:use"
    assert await provider.load_refresh_token(client, "rt-1") is not None


@pytest.mark.asyncio
async def test_code_exchange_falls_back_to_3600_without_expires_in(provider, client, monkeypatch):
    token = await sign_in(provider, client, monkeypatch, {"access_token": "at-1", "refresh_token": "rt-1"})

    assert token.expires_in == 3600


@pytest.mark.asyncio
async def test_refresh_returns_rotated_token(provider, client, monkeypatch):
    await sign_in(provider, client, monkeypatch, {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 3600})
    requests = fake_auth0(monkeypatch, [FakeResponse(200, {"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600})])

    old = await provider.load_refresh_token(client, "rt-1")
    token = await provider.exchange_refresh_token(client, old, [])

    assert token.access_token == "at-2"
    assert token.refresh_token == "rt-2"
    assert token.expires_in == 3600
    assert requests[0][1]["grant_type"] == "refresh_token"
    assert requests[0][1]["refresh_token"] == "rt-1"
    assert await provider.load_refresh_token(client, "rt-1") is None
    assert await provider.load_refresh_token(client, "rt-2") is not None


@pytest.mark.asyncio
async def test_rejected_refresh_returns_invalid_grant_and_forgets_token(provider, client, monkeypatch):
    await sign_in(provider, client, monkeypatch, {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 3600})
    fake_auth0(monkeypatch, [FakeResponse(403, {"error": "invalid_grant", "error_description": "Unknown or invalid refresh token."})])

    old = await provider.load_refresh_token(client, "rt-1")
    with pytest.raises(TokenError) as exc:
        await provider.exchange_refresh_token(client, old, [])

    assert exc.value.error == "invalid_grant"
    assert await provider.load_refresh_token(client, "rt-1") is None


@pytest.mark.asyncio
async def test_refresh_server_error_keeps_token(provider, client, monkeypatch):
    await sign_in(provider, client, monkeypatch, {"access_token": "at-1", "refresh_token": "rt-1", "expires_in": 3600})
    fake_auth0(monkeypatch, [FakeResponse(503, SimpleNamespace())])

    old = await provider.load_refresh_token(client, "rt-1")
    with pytest.raises(RuntimeError):
        await provider.exchange_refresh_token(client, old, [])

    assert await provider.load_refresh_token(client, "rt-1") is not None
