from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from mcp.server.auth.provider import AccessToken

from postgres_mcp.auth import McpAccessToken
from postgres_mcp.server import AccessMode
from postgres_mcp.server import get_sql_driver
from postgres_mcp.sql.safe_sql import SafeSqlDriver
from postgres_mcp.sql.sql_driver import DbConnPool
from postgres_mcp.sql.sql_driver import SqlDriver

DEV_TOKEN = McpAccessToken(token="t", client_id="c", scopes=["mcp:use"], is_dev=True)
NON_DEV_TOKEN = McpAccessToken(token="t", client_id="c", scopes=["mcp:use"], is_dev=False)
PLAIN_TOKEN = AccessToken(token="t", client_id="c", scopes=["mcp:use"])


@pytest.fixture
def dev_pool():
    return MagicMock(spec=DbConnPool)


@pytest.fixture
def restricted_pool():
    return MagicMock(spec=DbConnPool)


def base_conn(driver):
    """Return the connection pool behind a driver, unwrapping SafeSqlDriver."""
    inner = driver.sql_driver if isinstance(driver, SafeSqlDriver) else driver
    return inner.conn


@pytest.mark.parametrize("access_mode,expected_type", [(AccessMode.UNRESTRICTED, SqlDriver), (AccessMode.RESTRICTED, SafeSqlDriver)])
@pytest.mark.parametrize("token", [None, NON_DEV_TOKEN, DEV_TOKEN])
@pytest.mark.asyncio
async def test_without_restricted_pool_behaviour_is_unchanged(dev_pool, access_mode, expected_type, token):
    with (
        patch("postgres_mcp.server.current_access_mode", access_mode),
        patch("postgres_mcp.server.db_connection", dev_pool),
        patch("postgres_mcp.server.restricted_db_connection", None),
        patch("postgres_mcp.server.get_access_token", return_value=token),
    ):
        driver = await get_sql_driver()

    assert type(driver) is expected_type
    assert base_conn(driver) is dev_pool


@pytest.mark.parametrize("access_mode,expected_type", [(AccessMode.UNRESTRICTED, SqlDriver), (AccessMode.RESTRICTED, SafeSqlDriver)])
@pytest.mark.asyncio
async def test_dev_token_uses_dev_pool(dev_pool, restricted_pool, access_mode, expected_type):
    with (
        patch("postgres_mcp.server.current_access_mode", access_mode),
        patch("postgres_mcp.server.db_connection", dev_pool),
        patch("postgres_mcp.server.restricted_db_connection", restricted_pool),
        patch("postgres_mcp.server.get_access_token", return_value=DEV_TOKEN),
    ):
        driver = await get_sql_driver()

    assert type(driver) is expected_type
    assert base_conn(driver) is dev_pool


@pytest.mark.parametrize("access_mode", [AccessMode.UNRESTRICTED, AccessMode.RESTRICTED])
@pytest.mark.parametrize("token", [None, NON_DEV_TOKEN, PLAIN_TOKEN])
@pytest.mark.asyncio
async def test_everyone_else_uses_restricted_pool_with_safe_driver(dev_pool, restricted_pool, access_mode, token):
    with (
        patch("postgres_mcp.server.current_access_mode", access_mode),
        patch("postgres_mcp.server.db_connection", dev_pool),
        patch("postgres_mcp.server.restricted_db_connection", restricted_pool),
        patch("postgres_mcp.server.get_access_token", return_value=token),
    ):
        driver = await get_sql_driver()

    assert isinstance(driver, SafeSqlDriver)
    assert driver.timeout == 30
    assert base_conn(driver) is restricted_pool
