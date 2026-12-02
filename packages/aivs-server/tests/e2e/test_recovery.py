"""Recovery: a restore from the nightly dump, and a restart mid-traffic (NFR-A1, NFR-A4).

Both take the stack's application down, so, like ``test_resilience``, this
module runs as its own step after everything else (``.github/workflows/e2e.yml``)
and leaves the stack serving when it returns.
"""

from __future__ import annotations

import datetime as dt
import threading
import time
import uuid

import httpx
import pytest

from tests.e2e.stack import Stack, requires_stack
from tests.e2e.test_member_flow import API, finding, member_feed
from tests.e2e.test_resilience import wait_for_health

pytestmark = [pytest.mark.e2e, requires_stack]

#: What a restore must bring back exactly: the evidence, row for row, in order.
_EVIDENCE_DIGEST = """
SELECT count(*) || ':' || coalesce(max(id), 0) || ':' ||
       md5(coalesce(string_agg(id::text || '|' || action || '|' || coalesce(resource_id, ''),
                               ',' ORDER BY id), ''))
FROM audit_log
"""
_DENY_TRIGGERS = """
SELECT count(*) FROM pg_trigger AS t JOIN pg_proc AS p ON p.oid = t.tgfoid
WHERE NOT t.tgisinternal AND p.proname = 'aivs_deny_mutation'
"""


def _in_db(stack: Stack, script: str) -> None:
    """Run ``script`` in the database container as its owner (runbook section 6)."""
    result = stack.compose(
        "exec",
        "-T",
        "db",
        "sh",
        "-c",
        f'export PGPASSWORD="$POSTGRES_PASSWORD"; {script}',
    )
    assert result.returncode == 0, result.stderr


# ---------------------------------------------------------------------------
# NFR-A1: the nightly dump restores the record and its protections
# ---------------------------------------------------------------------------
@pytest.mark.requirement("NFR-A1")
def test_a_restore_from_the_nightly_dump_brings_back_the_record_and_its_protections(
    stack: Stack, isac_bearer: dict[str, str]
):
    evidence, triggers = stack.sql(_EVIDENCE_DIGEST), stack.sql(_DENY_TRIGGERS)
    assert int(triggers) > 0
    started = time.monotonic()

    # Back up as the runbook prescribes, then lose the database entirely.
    _in_db(stack, 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB" > /tmp/drill.dump')
    assert stack.compose("stop", "app").returncode == 0
    try:
        _in_db(
            stack,
            'psql -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 '
            '-c "DROP DATABASE \\"$POSTGRES_DB\\" WITH (FORCE)" '
            '-c "CREATE DATABASE \\"$POSTGRES_DB\\""',
        )
        # Restore, then the migration step, which re-grants the application
        # roles whatever the dump carried (runbook section 6, step 3).
        _in_db(
            stack,
            'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --exit-on-error /tmp/drill.dump',
        )
        migrated = stack.compose("--profile", "migrate", "run", "--rm", "migrate")
        assert migrated.returncode == 0, migrated.stderr
        _in_db(stack, 'vacuumdb -U "$POSTGRES_USER" -d "$POSTGRES_DB" --analyze-only')
    finally:
        assert stack.compose("start", "app").returncode == 0
    assert wait_for_health("healthy") == "healthy"

    assert stack.sql(_EVIDENCE_DIGEST) == evidence
    assert stack.sql(_DENY_TRIGGERS) == triggers
    sealed = stack.compose("exec", "-T", "app", "python", "-m", "aivs_server.rewrap_secrets")
    assert sealed.returncode == 0, sealed.stderr  # every sealed secret opens: runbook step 4
    with stack.client(stack.isac) as isac:
        assert isac.get("/api/v1/whoami", headers=isac_bearer).status_code == 200
    # Recorded, not asserted against NFR-A2's four hours: that target is about a
    # person following the runbook, which a script does in minutes.
    print(f"restore drill took {time.monotonic() - started:.0f}s")  # noqa: T201 - the drill's timing, for the CI log


# ---------------------------------------------------------------------------
# NFR-A4: a restart loses no accepted request and no scheduled release
# ---------------------------------------------------------------------------
def _file_drafts(stack: Stack, stop: threading.Event, accepted: list[str]) -> None:
    """File drafts until told to stop; keep the id of every one the server accepted."""
    _vulnerability, bundle = finding()
    with stack.client(stack.member) as member:
        while not stop.is_set():
            try:
                response = member.post(
                    API,
                    json={
                        "title": f"Restart probe {uuid.uuid4()}",
                        "discovery_scope": "ai_system",
                        "tlp": "amber",
                        "bundle": {**bundle, "id": f"bundle--{uuid.uuid4()}"},
                    },
                )
            except httpx.TransportError:
                continue  # refused to its caller: allowed
            if response.status_code == 201:
                accepted.append(response.json()["id"])
            time.sleep(0.2)


def _distribute_under_embargo(
    stack: Stack, isac_bearer: dict[str, str], release_at: dt.datetime
) -> str:
    vulnerability_id, bundle = finding()
    with stack.client(stack.member) as member, stack.client(stack.isac) as isac:
        created = member.post(
            API,
            json={
                "title": "Due during a restart",
                "discovery_scope": "ai_system",
                "tlp": "amber",
                "bundle": bundle,
            },
        )
        assert created.status_code == 201, created.text
        submission = f"{API}/{created.json()['id']}"
        assert member.post(f"{submission}/submit", json={}).status_code == 200
        assert isac.post(f"{submission}/validate", json={}, headers=isac_bearer).status_code == 200
        distributed = isac.post(
            f"{submission}/distribute",
            json={"circle_ids": [stack.raw["circle_id"]], "release_at": release_at.isoformat()},
            headers=isac_bearer,
        )
        assert distributed.status_code == 200, distributed.text
    return vulnerability_id


@pytest.mark.requirement("NFR-A4")
def test_a_restart_loses_no_accepted_request_and_no_scheduled_release(
    stack: Stack, isac_bearer: dict[str, str]
):
    release_at = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=40)
    embargoed = _distribute_under_embargo(stack, isac_bearer, release_at)

    stop, accepted = threading.Event(), []
    filer = threading.Thread(target=_file_drafts, args=(stack, stop, accepted))
    filer.start()
    try:
        time.sleep(3)
        assert stack.compose("restart", "app").returncode == 0
        assert wait_for_health("healthy") == "healthy"
        time.sleep(3)
    finally:
        stop.set()
        filer.join()

    # Asked of the database in one query: one GET per draft runs into the
    # proxy's per-certificate rate limit, which would read as a loss.
    kept = stack.sql(
        "SELECT id FROM submissions WHERE id::text = ANY(string_to_array(:'ids', ','))",
        ids=",".join(accepted),
    ).split()
    assert accepted, "no request was accepted around the restart"
    assert sorted(kept) == sorted(accepted), "a write answered 201 was lost in the restart"
    with stack.client(stack.member) as member:
        while dt.datetime.now(dt.UTC) < release_at + dt.timedelta(seconds=2):
            time.sleep(1)
        assert embargoed in member_feed(stack, member), "the release due in the restart is late"
