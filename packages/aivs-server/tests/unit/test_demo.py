"""The demonstration still runs, and still tells its story.

`demo/` is what an ISAC's leadership is shown, and nothing ran it: by
2026-12-02 its seed called `record_filing` and `owner_tokens_for` with the
signatures Phase P replaced, and its queries passed circle ids where
visibility now takes membership intervals. Type checking does not cover
`demo/`, and the scenario reads the database directly, so the first person to
find out would have been the audience. This runs the seed and every step of the
scenario against a scratch database, the way an operator would.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from tests.conftest import TEST_DATABASE_URL

pytestmark = [pytest.mark.db, pytest.mark.slow]

_DEMO = Path(__file__).resolve().parents[4] / "demo"
#: The seed releases its content this long after seeding (seed.py).
_RELEASE_SECONDS = 31


@pytest.fixture(scope="module")
def demo() -> Iterator[tuple[str, str]]:
    """A seeded demo database, past its embargo: its URL, and what members saw before."""
    test_url = make_url(TEST_DATABASE_URL)
    scratch = f"{test_url.database}_demo"
    admin = create_engine(test_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)'))
        connection.execute(text(f'CREATE DATABASE "{scratch}"'))
    url = test_url.set(database=scratch).render_as_string(hide_password=False)
    try:
        _run(url, "seed.py", "--database-url", url, "--reset")
        before = _query(url, "visibility")
        # Every test reads after the release, whatever order they run in.
        time.sleep(_RELEASE_SECONDS)
        yield url, before
    finally:
        with admin.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)'))
        admin.dispose()


def _run(url: str, script: str, *args: str) -> str:
    result = subprocess.run(  # noqa: S603 - our own scripts, fixed arguments
        [sys.executable, str(_DEMO / script), *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env={**os.environ, "AIVS_DEMO_DATABASE_URL": url},
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


def _query(url: str, command: str) -> str:
    return _run(url, "_query.py", command)


def _line(output: str, firm: str) -> str:
    return next(line for line in output.splitlines() if firm in line)


def test_the_embargo_holds_and_then_the_two_circles_see_it_and_the_third_does_not(demo):
    demo_url, before = demo
    after = _query(demo_url, "visibility")

    assert "nothing visible" in _line(before, "Meridian Global Bank")
    assert "visible" in _line(after, "Meridian Global Bank")
    assert "nothing visible" not in _line(after, "Atlantic Clearing Corporation")
    assert "nothing visible" in _line(after, "Ridgeline Utilities")


def test_the_receipts_record_who_collected_it(demo):
    demo_url, _before = demo
    _query(demo_url, "poll")
    receipts = _query(demo_url, "receipts")

    assert "retrieved" in _line(receipts, "Meridian Global Bank")
    assert "Ridgeline" not in receipts


def test_each_recipients_page_says_what_to_do_and_how_early_it_knew(demo):
    demo_url, _before = demo
    page = _query(demo_url, "page")
    lead = _query(demo_url, "lead")

    assert "says what to do: remediation" in _line(page, "Atlantic Clearing Corporation")
    assert "no page" in _line(page, "Ridgeline Utilities")
    assert "days ahead of NVD" in _line(lead, "Meridian Global Bank")
