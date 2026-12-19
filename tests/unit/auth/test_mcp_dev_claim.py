from types import SimpleNamespace

import pytest

from postgres_mcp.auth.auth0 import Auth0Config
from postgres_mcp.auth.auth0 import Auth0TokenVerifier
from postgres_mcp.auth.auth0 import McpAccessToken
from postgres_mcp.auth.auth0_proxy import Auth0ProxyProvider

BASE_PAYLOAD = {"sub": "auth0|123", "azp": "claude", "exp": 2_000_000_000, "iat": 1_900_000_000, "scope": "mcp:use"}

CLAIM_CASES = [
    ({"mcp_dev": True}, True),
    ({"mcp_dev": False}, False),
    ({"mcp_dev": "true"}, False),
    ({"mcp_dev": 1}, False),
    ({}, False),
]


@pytest.mark.parametrize("extra,expected", CLAIM_CASES)
@pytest.mark.asyncio
async def test_verifier_sets_is_dev_only_for_boolean_true(monkeypatch, extra, expected):
    verifier = Auth0TokenVerifier(
        Auth0Config(
            issuer_url="https://example.us.auth0.com/",
            audience="https://postgres-mcp",
            resource_server_url="https://mcp.example.com",
            required_scopes=["mcp:use"],
        )
    )
    monkeypatch.setattr(verifier, "_jwks_client", SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key="k")))
    monkeypatch.setattr("postgres_mcp.auth.auth0.jwt.decode", lambda *a, **kw: {**BASE_PAYLOAD, **extra})

    token = await verifier.verify_token("t")

    assert isinstance(token, McpAccessToken)
    assert token.is_dev is expected


@pytest.mark.parametrize("extra,expected", CLAIM_CASES)
@pytest.mark.asyncio
async def test_proxy_sets_is_dev_only_for_boolean_true(monkeypatch, extra, expected):
    provider = Auth0ProxyProvider(
        issuer_url="https://example.us.auth0.com",
        audience="https://postgres-mcp",
        client_id="c",
        client_secret="s",
        callback_url="https://mcp.example.com/oauth/callback",
        required_scopes=["mcp:use"],
    )
    monkeypatch.setattr(provider, "_jwks_client", SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key="k")))
    monkeypatch.setattr("postgres_mcp.auth.auth0_proxy.jwt.decode", lambda *a, **kw: {**BASE_PAYLOAD, **extra})

    token = await provider.load_access_token("t")

    assert isinstance(token, McpAccessToken)
    assert token.is_dev is expected
