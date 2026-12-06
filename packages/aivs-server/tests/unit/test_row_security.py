"""SQL on the member login reads one firm's content, whatever SQL it is (R32, Q54).

These run raw SQL on the member login, as injected SQL would: not through
the application's queries, whose visibility clause is the first line and is
tested elsewhere. Each refusal is tested with its pair, the same rows with a
claim that verifies.

The world: two member firms in one circle, a third circle neither is in,
content distributed before one of them joined, an embargo, and each firm's
own draft. The embargoed filing waits for a vendor, which is in no circle.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import time
import uuid
from typing import Any

import pytest
from sqlalchemy import Connection, select, text

from aivs_schemas.enums import EmbargoPolicy, OrgType, SubmissionState
from aivs_server.auth.memberships import load_circle_grants
from aivs_server.auth.policy import visible_content_clause
from aivs_server.db.engine import PrivilegeRefusedError
from aivs_server.db.models import Distribution, Embargo, Submission
from aivs_server.db.row_security import (
    CLAIM_LIFETIME_SECONDS,
    CLAIM_SETTING,
    ClaimSigner,
    bind_claim,
    load_claim_signer,
)
from tests.conftest import proxy_headers

pytestmark = pytest.mark.db

DAY = dt.timedelta(days=1)


@pytest.fixture
async def signer(session) -> ClaimSigner:
    return await load_claim_signer(session)


@pytest.fixture
async def world(session, make_org, make_circle, join_circle, publish, signer) -> dict[str, Any]:
    now = dt.datetime.now(dt.UTC)
    alpha = await make_org("alpha-bank", org_type=OrgType.GSIB)
    beta = await make_org("beta-bank", org_type=OrgType.GSIB)
    gamma = await make_org("gamma-bank", org_type=OrgType.GSIB)
    vendor = await make_org("model-vendor", org_type=OrgType.VENDOR)
    shared = await make_circle("shared")
    elsewhere = await make_circle("elsewhere")
    await join_circle(alpha, shared)
    await join_circle(beta, shared, joined_at=now - 10 * DAY)
    await join_circle(gamma, elsewhere)

    _s, readable, _d = await publish(gamma, shared, name="readable by both")
    _s, before_beta, _d = await publish(
        gamma, shared, name="before beta", date_added=now - 30 * DAY
    )
    held, embargoed, _d = await publish(gamma, shared, name="embargoed", date_added=now + DAY)
    session.add(
        Embargo(
            submission_id=held.id,
            policy=EmbargoPolicy.COORDINATED,
            release_at=now + DAY,
            vendor_org_id=vendor.id,
            coordination_notes="waiting on the vendor's fix",
        )
    )
    await session.commit()
    _s, other_circle, _d = await publish(gamma, elsewhere, name="other circle")
    alpha_draft = await _draft(session, publish, alpha, shared, "alpha's draft")
    beta_draft = await _draft(session, publish, beta, shared, "beta's draft")
    return {
        "alpha": alpha,
        "beta": beta,
        "gamma": gamma,
        "vendor": vendor,
        "names": {
            "readable": "readable by both",
            "before_beta": "before beta",
            "embargoed": "embargoed",
            "other_circle": "other circle",
            "alpha_draft": "alpha's draft",
            "beta_draft": "beta's draft",
        },
        "ids": {
            "readable": readable.id,
            "before_beta": before_beta.id,
            "embargoed": embargoed.id,
            "other_circle": other_circle.id,
            "alpha_draft": alpha_draft,
            "beta_draft": beta_draft,
        },
    }


async def _draft(session, publish, org, circle, name: str) -> uuid.UUID:
    """A draft's object: filed, never distributed (its distribution row removed)."""
    _submission, stored, distribution = await publish(
        org, circle, name=name, state=SubmissionState.DRAFT
    )
    await session.delete(distribution)
    await session.commit()
    return stored.id


async def names_read(member_engine, claim_for: Any = None) -> set[str]:
    """The object names the member login reads, with ``claim_for(connection)`` run first."""
    async with member_engine.connect() as connection:
        if claim_for is not None:
            await connection.run_sync(claim_for)
        rows = await connection.execute(text("SELECT name FROM public.stix_objects"))
        return {name for (name,) in rows}


async def titles_read(member_engine, claim_for: Any = None) -> set[str]:
    """The submission titles the member login reads, with ``claim_for(connection)`` run first."""
    async with member_engine.connect() as connection:
        if claim_for is not None:
            await connection.run_sync(claim_for)
        rows = await connection.execute(text("SELECT title FROM public.submissions"))
        return {title for (title,) in rows}


async def embargo_notes_read(member_engine, claim_for: Any = None) -> set[str]:
    async with member_engine.connect() as connection:
        if claim_for is not None:
            await connection.run_sync(claim_for)
        rows = await connection.execute(text("SELECT coordination_notes FROM public.embargoes"))
        return {notes for (notes,) in rows}


def claim_of(org_id: uuid.UUID):
    return lambda connection: bind_claim(connection, org_id)


def set_claim(value: str):
    def run(connection: Connection) -> None:
        connection.execute(
            text("SELECT set_config(:setting, :value, true)"),
            {"setting": CLAIM_SETTING, "value": value},
        )

    return run


def backend_pid(connection: Connection) -> int:
    return int(connection.connection.driver_connection.info.backend_pid)


# ---------------------------------------------------------------------------
# What a verified claim reads
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-112")
async def test_a_firm_reads_its_circles_released_content_and_its_own_drafts(member_engine, world):
    names = world["names"]

    read = await names_read(member_engine, claim_of(world["beta"].id))

    assert read == {names["readable"], names["beta_draft"]}


async def test_a_founding_member_reads_the_archive_too(member_engine, world):
    """The pair for the membership interval: alpha joined before it was shared."""
    names = world["names"]

    read = await names_read(member_engine, claim_of(world["alpha"].id))

    assert read == {names["readable"], names["before_beta"], names["alpha_draft"]}


@pytest.mark.requirement("SF-112")
async def test_with_no_claim_the_member_login_reads_nothing(member_engine, world):
    assert await names_read(member_engine) == set()
    async with member_engine.connect() as connection:
        count = await connection.scalar(text("SELECT count(*) FROM public.distributions"))
    assert count == 0


@pytest.mark.requirement("SF-112")
async def test_a_firm_reads_the_titles_of_what_it_can_read_and_of_its_own_drafts(
    member_engine, world
):
    """Phase 2: a filing's title and summary are content, under the same rule."""
    names = world["names"]

    read = await titles_read(member_engine, claim_of(world["beta"].id))

    assert read == {names["readable"], names["beta_draft"]}


async def test_a_founding_member_reads_the_archives_titles_too(member_engine, world):
    names = world["names"]

    read = await titles_read(member_engine, claim_of(world["alpha"].id))

    assert read == {names["readable"], names["before_beta"], names["alpha_draft"]}


@pytest.mark.requirement("SF-112")
async def test_with_no_claim_the_member_login_reads_no_filing_and_no_embargo(member_engine, world):
    assert await titles_read(member_engine) == set()
    assert await embargo_notes_read(member_engine) == set()


@pytest.mark.requirement("SF-112")
async def test_an_embargo_is_read_by_its_filer_and_its_vendor_and_by_no_circle_member(
    member_engine, world
):
    """Coordination notes are content. Alpha shares the circle, but the content
    is not released; the vendor is in no circle, and is told by id that a
    release waits for it (SF-111)."""
    notes = {"waiting on the vendor's fix"}

    assert await embargo_notes_read(member_engine, claim_of(world["alpha"].id)) == set()
    assert await embargo_notes_read(member_engine, claim_of(world["gamma"].id)) == notes
    assert await embargo_notes_read(member_engine, claim_of(world["vendor"].id)) == notes


async def test_the_vendor_reads_the_embargo_and_not_the_filing(member_engine, world):
    assert await titles_read(member_engine, claim_of(world["vendor"].id)) == set()


#: A copy of the caller's own draft under a new id: every column the table
#: requires, whatever they are by then.
_COPY_OWN_DRAFT = text(
    "INSERT INTO public.submissions SELECT (jsonb_populate_record(NULL::public.submissions, "
    "to_jsonb(draft) || jsonb_build_object('id', CAST(:new_id AS text)))).* "
    "FROM public.submissions draft WHERE draft.title = :title"
)
_RECORD_FILER = text(
    "INSERT INTO attribution.submitters (submission_id, org_id) VALUES (:new_id, :org_id)"
)


@pytest.mark.requirement("SF-112")
async def test_a_firm_cannot_insert_a_filing_that_is_not_recorded_as_its_own(member_engine, world):
    params = {"new_id": str(uuid.uuid4()), "title": world["names"]["alpha_draft"]}

    async with member_engine.connect() as connection:
        await connection.run_sync(claim_of(world["alpha"].id))
        with pytest.raises(PrivilegeRefusedError, match="row-level security"):
            await connection.execute(_COPY_OWN_DRAFT, params)


@pytest.mark.requirement("SF-112")
async def test_a_firm_cannot_file_in_another_firms_name(member_engine, world):
    """The member login may record any filer, and could once file a whole
    submission in a peer's name with no audited creation (SF-91's detection
    rules were the only answer). A filer naming another firm does not make
    the row the acting firm's own, so the submission is refused."""
    params = {"new_id": str(uuid.uuid4()), "title": world["names"]["alpha_draft"]}

    async with member_engine.connect() as connection:
        await connection.run_sync(claim_of(world["alpha"].id))
        await connection.execute(_RECORD_FILER, {**params, "org_id": world["beta"].id})
        with pytest.raises(PrivilegeRefusedError, match="row-level security"):
            await connection.execute(_COPY_OWN_DRAFT, params)


async def test_a_firm_inserts_a_filing_recorded_as_its_own(member_engine, world):
    """The pair: the order ``attribution.record_filing`` uses, filer first."""
    params = {"new_id": str(uuid.uuid4()), "title": world["names"]["alpha_draft"]}

    async with member_engine.connect() as connection:
        await connection.run_sync(claim_of(world["alpha"].id))
        await connection.execute(_RECORD_FILER, {**params, "org_id": world["alpha"].id})
        await connection.execute(_COPY_OWN_DRAFT, params)
        copies = await connection.scalar(
            text("SELECT count(*) FROM public.submissions WHERE title = :title"), params
        )
        await connection.rollback()

    assert copies == 2


# ---------------------------------------------------------------------------
# Claims that do not verify
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-112")
async def test_an_unsigned_organisation_id_reads_nothing(member_engine, world):
    """What injected SQL can do: set the setting to whatever it likes. Right in
    every part but the signature, so only the signature can refuse it."""

    def forged(connection: Connection) -> None:
        claim = f"v1|{world['alpha'].id}|{backend_pid(connection)}|{int(time.time()) + 60}"
        set_claim(f"{claim}|{'0' * 64}")(connection)

    assert await names_read(member_engine, forged) == set()


@pytest.mark.requirement("SF-112")
async def test_a_signed_claim_edited_to_another_firm_reads_nothing(member_engine, world, signer):
    def edited(connection: Connection) -> None:
        claim = signer.claim(world["beta"].id, backend_pid(connection), now_epoch=int(time.time()))
        set_claim(claim.replace(str(world["beta"].id), str(world["alpha"].id)))(connection)

    assert await names_read(member_engine, edited) == set()


@pytest.mark.requirement("SF-112")
async def test_a_claim_signed_for_another_connection_reads_nothing(member_engine, world, signer):
    def elsewhere(connection: Connection) -> None:
        claim = signer.claim(
            world["alpha"].id, backend_pid(connection) + 1, now_epoch=int(time.time())
        )
        set_claim(claim)(connection)

    assert await names_read(member_engine, elsewhere) == set()


@pytest.mark.requirement("SF-112")
async def test_an_expired_claim_reads_nothing(member_engine, world, signer):
    def expired(connection: Connection) -> None:
        long_ago = int(time.time()) - CLAIM_LIFETIME_SECONDS - 1
        set_claim(signer.claim(world["alpha"].id, backend_pid(connection), now_epoch=long_ago))(
            connection
        )

    assert await names_read(member_engine, expired) == set()


async def test_a_claim_under_another_key_reads_nothing(member_engine, world, signer):
    other = dataclasses.replace(signer, key=bytes(32))

    def foreign(connection: Connection) -> None:
        claim = other.claim(world["alpha"].id, backend_pid(connection), now_epoch=int(time.time()))
        set_claim(claim)(connection)

    assert await names_read(member_engine, foreign) == set()


async def test_a_claim_ends_with_its_transaction(member_engine, world):
    """A pooled connection carries no firm's claim into the next request."""
    async with member_engine.connect() as connection:
        await connection.run_sync(claim_of(world["alpha"].id))
        await connection.commit()
        count = await connection.scalar(text("SELECT count(*) FROM public.stix_objects"))

    assert count == 0


# ---------------------------------------------------------------------------
# The key, and writes
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-112")
@pytest.mark.parametrize(
    "statement",
    ["SELECT aivs_guard.claim_signing_key()", "SELECT key FROM aivs_guard.claim_key"],
)
async def test_the_member_login_cannot_read_the_key(member_engine, statement):
    async with member_engine.connect() as connection:
        with pytest.raises(PrivilegeRefusedError, match="permission denied"):
            await connection.execute(text(statement))


@pytest.mark.requirement("SF-112")
async def test_a_firm_cannot_insert_objects_into_another_firms_submission(
    session, member_engine, world
):
    beta_submission = await session.scalar(
        select(Submission.id).where(Submission.title == world["names"]["beta_draft"])
    )
    insert = text(
        "INSERT INTO public.stix_objects "
        "(id, stix_id, type, spec_version, created, modified, submission_id, raw, owner_token) "
        "VALUES (gen_random_uuid(), :stix_id, 'note', '2.1', now(), now(), :submission, "
        "'{}'::jsonb, 'x')"
    )

    async with member_engine.connect() as connection:
        await connection.run_sync(claim_of(world["alpha"].id))
        with pytest.raises(PrivilegeRefusedError, match="row-level security"):
            await connection.execute(
                insert, {"stix_id": f"note--{uuid.uuid4()}", "submission": beta_submission}
            )


# ---------------------------------------------------------------------------
# The two descriptions of visibility agree
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-112")
async def test_the_policy_admits_exactly_what_the_application_shows_plus_own_filings(
    session, member_engine, world
):
    """The policy is the circle and interval rule again, in SQL; the two must not drift.

    For each firm: distributions the application's clause shows, plus the
    firm's own filings', are exactly the distributions the member login reads.
    """
    now = dt.datetime.now(dt.UTC)
    for org in (world["alpha"], world["beta"]):
        grants = {
            circle_id: grant.intervals
            for circle_id, grant in (await load_circle_grants(session, org.id)).items()
        }
        shown = set(
            (
                await session.execute(
                    select(Distribution.id)
                    .join(Submission, Submission.id == Distribution.submission_id)
                    .where(visible_content_clause(grants, now))
                )
            ).scalars()
        )
        async with member_engine.connect() as connection:
            await connection.run_sync(claim_of(org.id))
            reached = {
                row_id
                for (row_id,) in await connection.execute(text("SELECT id FROM distributions"))
            }
        assert reached == shown, org.slug


# ---------------------------------------------------------------------------
# Through the application
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-112")
async def test_a_member_request_reads_through_its_claim(
    client, make_org, make_cert, make_circle, join_circle, make_collection, publish
):
    """The application binds the claim on its own: a member's TAXII poll reads
    its circle's content on the member login, where no claim reads nothing."""
    member = await make_org("delta-bank", org_type=OrgType.GSIB)
    pem, _ = await make_cert(member)
    circle = await make_circle("delta-circle")
    await join_circle(member, circle)
    collection = await make_collection(circle)
    await publish(member, circle, name="delta's advisory")

    response = await client.get(
        f"/taxii2/aivs/collections/{collection.id}/objects/", headers=proxy_headers(pem)
    )

    assert response.status_code == 200, response.text
    assert [item["name"] for item in response.json()["objects"]] == ["delta's advisory"]
