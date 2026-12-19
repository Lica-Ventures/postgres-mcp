# MGO-1770: Request offline_access so MCP clients can refresh

## Target

In Auth0 proxy mode, MCP clients (such as Claude connectors) must refresh their
access token by themselves, and not ask the user to sign in again when it expires.

- `authorize` asks Auth0 for the `offline_access` scope, so Auth0 issues a refresh token.
- The token response reports the real `expires_in` from Auth0, not a fixed `3600`.
- When Auth0 rejects a refresh token (expired, revoked or reused after rotation),
  the token endpoint returns `invalid_grant` and forgets that refresh token.
  Today it raises an HTTP error, which becomes a `500`.

## Non-targets

- Persistent storage of clients and tokens. They stay in memory, so a restart
  still signs every user out.
- Auth0 tenant settings (offline access on the API, rotation, lifetimes).
  They are set in the Auth0 dashboard, not in code.
- `offline_access` is not added to the scopes stored for the MCP client. It is
  only sent to Auth0.

## Approach

File: `src/postgres_mcp/auth/auth0_proxy.py`

1. `authorize`: add `offline_access` to the scopes sent to Auth0, in a fixed order.
2. `handle_callback`: store Auth0's `expires_in` with the code.
3. `exchange_authorization_code` and `exchange_refresh_token`: return that `expires_in`.
   If Auth0 does not send it, fall back to `3600`, as today.
4. `exchange_refresh_token`: on a `4xx` from Auth0, drop the refresh token and raise
   `TokenError("invalid_grant")`. Other errors still raise.

## Tests

New file: `tests/unit/auth/test_auth0_proxy.py`, with Auth0 and JWT decoding faked.

- The Auth0 authorize URL contains `offline_access`, `openid` and the client's scopes.
- The stored MCP scopes do not contain `offline_access`.
- The code exchange returns Auth0's refresh token and real `expires_in`.
- A refresh returns the rotated refresh token. The old one no longer loads, the new one does.
- A refresh that Auth0 rejects raises `TokenError` with `invalid_grant`, and the token no longer loads.
- Without `expires_in` from Auth0, the response falls back to `3600`.
