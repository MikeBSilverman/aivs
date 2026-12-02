"""Every application connection plans each query with its own values (NFR-P5).

psycopg prepares a repeated statement on the server, and PostgreSQL may then
plan it once, generically, for every value. The load fixture caught a member's
TAXII page going from 3 ms to 640 ms on the eleventh execution on one
connection. The engines now ask for custom plans; this reads the setting back
from a real connection on each login, so dropping the option fails here and not
only in a weekly load run.
"""

from __future__ import annotations

import pytest
from sqlalchemy import text

from aivs_server.db.engine import _build_engine

pytestmark = pytest.mark.db


@pytest.mark.requirement("NFR-P5")
async def test_both_logins_plan_each_query_with_its_values(settings):
    for url in (settings.database_url, settings.member_database_url):
        engine = _build_engine(settings, url.get_secret_value())
        try:
            async with engine.connect() as connection:
                mode = await connection.scalar(text("SHOW plan_cache_mode"))
        finally:
            await engine.dispose()
        assert mode == "force_custom_plan"
