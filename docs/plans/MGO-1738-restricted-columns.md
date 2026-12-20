# MGO-1738: Per-user database login (developer and restricted pools)

## Target

When a second database URL is configured, the server picks the database login per request:

- A token with the claim `mcp_dev: true` uses `DATABASE_URI` (the developer login).
- Every other request uses `DATABASE_URI_RESTRICTED` (the restricted login), always through
  `SafeSqlDriver`. This includes a missing claim, a false claim, and no token at all (fail closed).
- Without `DATABASE_URI_RESTRICTED`, the server works exactly as today, with one pool.

Which columns each login can read is enforced by Postgres grants, not by this code.

## Non-targets

- The database roles and grants. They are created by SQL kept outside this public repo.
- The identity-provider rule that adds the `mcp_dev` claim.
- Query audit logging.
- Hiding columns in tool output. The database already hides them from `information_schema`.

## Approach

1. `auth/`: add `McpAccessToken`, an `AccessToken` with `is_dev: bool`. Both the token verifier
   (`auth0.py`) and the proxy (`auth0_proxy.py`) set it from the `mcp_dev` claim (`True` only
   for the boolean `true`).
2. `server.py`:
   - add `restricted_db_connection`, connected at startup when `DATABASE_URI_RESTRICTED` is set,
     and closed at shutdown;
   - `get_sql_driver()` returns `SafeSqlDriver` on the restricted pool unless the current
     request's token has `is_dev`.

## Tests

- Verifier and proxy: `is_dev` is `True` for `mcp_dev: true`, and `False` when the claim is
  missing, `false`, or a string such as `"true"`.
- `get_sql_driver()`:
  - no restricted pool: same behaviour as today for both access modes;
  - restricted pool and dev token: the developer pool, with the current access mode;
  - restricted pool and non-dev token, or no token: `SafeSqlDriver` on the restricted pool,
    even in unrestricted mode.
