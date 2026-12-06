"""Coordinated embargoes: the vendor says it is ready, an editor releases (Q53, R47).

``coordinated`` was accepted and ignored: a submitter choosing it got a timer
whatever the vendor did. Now an editor names the vendor at distribution; the
embargo holds until a backstop (the instance's default unless the editor gives
a date); the vendor, and only the vendor, records that it is ready; and an
editor releases through early release, which re-checks the content rules.
The vendor's signal itself makes nothing readable: only an ISAC editor
distributes.

Each refusal is tested with its pair, and the vendor's "not found" is compared
byte for byte with an absent embargo's, since any difference would tell a
vendor about embargoes it is no party to.
"""

from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Any

import pytest
from sqlalchemy import func, select

from aivs_schemas.enums import EmbargoPolicy, EmbargoStatus, OperatorRole, OrgStatus, OrgType
from aivs_server.db.models import AuditLog, Distribution, Embargo, InstanceControl
from aivs_server.services.coordination import DEFAULT_BACKSTOP_DAYS, NOT_AWAITING_YOU
from aivs_server.services.embargo import sweep_due_embargoes
from tests.conftest import TEST_ATTRIBUTION_KEY, proxy_headers
from tests.unit.contribution_world import (
    LATER,
    course_of_action_about,
    file,
    seed,
    submit_and_validate,
    vulnerability_raw,
)
from tests.unit.test_portal_admin import csrf, sign_in

pytestmark = pytest.mark.db

API = "/api/v1/submissions"
READY = "/api/v1/embargoes/{}/vendor-ready"
AWAITING = "/api/v1/embargoes/awaiting-vendor"
BACKSTOP = "/api/v1/admin/instance/coordinated-backstop"
DAY = dt.timedelta(days=1)


@pytest.fixture
async def world(make_org, make_cert, make_circle, make_collection, join_circle, isac, isac_org):
    """A contributor, a reader, a vendor and a second vendor, with the ISAC's editor."""
    circle = await make_circle("coordination")
    collection = await make_collection(circle)
    contributor = await make_org("meridian-global", org_type=OrgType.GSIB)
    contributor_pem, _ = await make_cert(contributor)
    reader = await make_org("atlantic-clearing", org_type=OrgType.GSIB)
    reader_pem, _ = await make_cert(reader)
    vendor = await make_org("gateway-systems", org_type=OrgType.VENDOR)
    vendor_pem, _ = await make_cert(vendor)
    other_vendor = await make_org("other-vendor", org_type=OrgType.VENDOR)
    other_vendor_pem, _ = await make_cert(other_vendor)
    for org in (contributor, reader, isac_org):
        await join_circle(org, circle)
    _isac_org, editor = isac
    return {
        "circle": circle,
        "collection": collection,
        "contributor_pem": contributor_pem,
        "reader_pem": reader_pem,
        "vendor": vendor,
        "vendor_pem": vendor_pem,
        "other_vendor": other_vendor,
        "other_vendor_pem": other_vendor_pem,
        "editor": editor,
        "isac_org": isac_org,
    }


async def validated_workaround(client, session, world) -> tuple[uuid.UUID, str]:
    """A workaround on a public vulnerability, validated and ready to distribute."""
    target = f"vulnerability--{uuid.uuid4()}"
    await seed(
        session,
        world["isac_org"],
        vulnerability_raw(target, cve_status="published"),
        circle=world["circle"],
    )
    pem = world["contributor_pem"]
    filed = await file(client, pem, course_of_action_about(target), scope="disclosed_third_party")
    assert filed.status_code == 201, filed.text
    validated = await submit_and_validate(client, pem, filed.json()["id"], world["editor"])
    assert validated.status_code == 200, validated.text
    return uuid.UUID(filed.json()["id"]), target


async def distribute(client, world, submission_id, **extra: Any):
    return await client.post(
        f"{API}/{submission_id}/distribute",
        json={"circle_ids": [str(world["circle"].id)], **extra},
        headers=world["editor"],
    )


@pytest.fixture
async def coordinated(client, session, world) -> dict[str, Any]:
    """Distributed under a coordinated embargo naming the vendor, with no date given."""
    submission_id, target = await validated_workaround(client, session, world)
    distributed = await distribute(
        client, world, submission_id, coordinating_vendor_org_id=str(world["vendor"].id)
    )
    assert distributed.status_code == 200, distributed.text
    return {"submission_id": submission_id, "target": target}


async def embargo_of(session, submission_id: uuid.UUID) -> Embargo:
    return (
        await session.execute(
            select(Embargo)
            .where(Embargo.submission_id == submission_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


async def readable_rows(session, submission_id: uuid.UUID, when: dt.datetime) -> int:
    return await session.scalar(
        select(func.count())
        .select_from(Distribution)
        .where(Distribution.submission_id == submission_id, Distribution.date_added <= when)
    )


async def audit_rows(session, action: str) -> list[AuditLog]:
    return list(
        (await session.execute(select(AuditLog).where(AuditLog.action == action))).scalars()
    )


async def reader_sees(client, world) -> set[str]:
    response = await client.get(
        f"/taxii2/aivs/collections/{world['collection'].id}/objects/",
        headers=proxy_headers(world["reader_pem"]),
    )
    assert response.status_code == 200
    return {item["type"] for item in response.json().get("objects", [])}


# ---------------------------------------------------------------------------
# Distribution and the backstop
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-111")
async def test_naming_a_vendor_makes_the_embargo_coordinated_with_the_default_backstop(
    session, coordinated, world
):
    embargo = await embargo_of(session, coordinated["submission_id"])

    assert embargo.policy is EmbargoPolicy.COORDINATED
    assert embargo.vendor_org_id == world["vendor"].id
    expected = dt.datetime.now(dt.UTC) + DEFAULT_BACKSTOP_DAYS * DAY
    assert abs(embargo.release_at - expected) < dt.timedelta(minutes=5)
    assert await readable_rows(session, coordinated["submission_id"], embargo.release_at) > 0
    assert await readable_rows(session, coordinated["submission_id"], embargo.release_at - DAY) == 0


async def test_an_editors_date_is_the_backstop(client, session, world):
    submission_id, _target = await validated_workaround(client, session, world)
    backstop = dt.datetime.now(dt.UTC) + 7 * DAY

    distributed = await distribute(
        client,
        world,
        submission_id,
        release_at=backstop.isoformat(),
        coordinating_vendor_org_id=str(world["vendor"].id),
    )

    assert distributed.status_code == 200, distributed.text
    embargo = await embargo_of(session, submission_id)
    assert embargo.policy is EmbargoPolicy.COORDINATED
    assert abs(embargo.release_at - backstop) < dt.timedelta(seconds=1)


async def test_without_a_vendor_a_dated_embargo_is_a_timer(client, session, world):
    """The pair: nothing changes for an ordinary embargo."""
    submission_id, _target = await validated_workaround(client, session, world)

    distributed = await distribute(
        client, world, submission_id, release_at=(dt.datetime.now(dt.UTC) + DAY).isoformat()
    )

    assert distributed.status_code == 200, distributed.text
    embargo = await embargo_of(session, submission_id)
    assert embargo.policy is EmbargoPolicy.TIMER
    assert embargo.vendor_org_id is None


@pytest.mark.requirement("SF-111")
@pytest.mark.parametrize(
    ("org_type", "status"),
    [(OrgType.GSIB, OrgStatus.ACTIVE), (OrgType.VENDOR, OrgStatus.SUSPENDED)],
)
async def test_the_coordinating_party_must_be_an_active_vendor(
    client, session, world, make_org, org_type, status
):
    party = await make_org("not-a-party", org_type=org_type, status=status)
    submission_id, _target = await validated_workaround(client, session, world)

    refused = await distribute(
        client, world, submission_id, coordinating_vendor_org_id=str(party.id)
    )

    assert refused.status_code == 409, refused.text
    assert "vendor" in refused.json()["title"]
    assert await session.scalar(select(func.count()).select_from(Embargo)) == 0


@pytest.mark.requirement("SF-111")
async def test_a_system_admin_changes_the_default_backstop(
    client, session, world, isac_org, make_cert, make_operator, human_headers
):
    pem, _ = await make_cert(isac_org)
    admin, _seed = await make_operator(isac_org, roles=(OperatorRole.SYSTEM_ADMIN,))
    admin_headers = await human_headers(admin, pem)

    changed = await client.put(BACKSTOP, json={"days": 45}, headers=admin_headers)
    assert changed.status_code == 200, changed.text
    submission_id, _target = await validated_workaround(client, session, world)
    distributed = await distribute(
        client, world, submission_id, coordinating_vendor_org_id=str(world["vendor"].id)
    )

    assert distributed.status_code == 200, distributed.text
    embargo = await embargo_of(session, submission_id)
    expected = dt.datetime.now(dt.UTC) + 45 * DAY
    assert abs(embargo.release_at - expected) < dt.timedelta(minutes=5)
    [row] = await audit_rows(session, "instance.coordinated_backstop_changed")
    assert row.details == {"from": DEFAULT_BACKSTOP_DAYS, "to": 45}
    read = await client.get(BACKSTOP, headers=world["editor"])
    assert read.json() == {"days": 45}


@pytest.mark.requirement("SF-111")
async def test_an_editor_cannot_change_the_default_backstop(client, session, world):
    refused = await client.put(BACKSTOP, json={"days": 365}, headers=world["editor"])

    assert refused.status_code == 403
    days = await session.scalar(select(InstanceControl.coordinated_backstop_days))
    assert days in (None, DEFAULT_BACKSTOP_DAYS)


@pytest.mark.parametrize("days", [0, 366])
async def test_the_backstop_stays_within_a_year(
    client, isac_org, make_cert, make_operator, human_headers, days
):
    pem, _ = await make_cert(isac_org)
    admin, _seed = await make_operator(isac_org, roles=(OperatorRole.SYSTEM_ADMIN,))

    refused = await client.put(
        BACKSTOP, json={"days": days}, headers=await human_headers(admin, pem)
    )

    assert refused.status_code == 400


# ---------------------------------------------------------------------------
# The vendor's signal
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-111")
async def test_the_named_vendor_says_it_is_ready_and_nothing_is_released(
    client, session, coordinated, world
):
    said = await client.post(
        READY.format(coordinated["submission_id"]), headers=proxy_headers(world["vendor_pem"])
    )

    assert said.status_code == 200, said.text
    assert said.json()["vendor_ready_at"] is not None
    embargo = await embargo_of(session, coordinated["submission_id"])
    assert embargo.vendor_ready_at is not None
    assert embargo.status is EmbargoStatus.PENDING
    assert "course-of-action" not in await reader_sees(client, world)
    [row] = await audit_rows(session, "embargo.vendor_ready")
    assert row.org_id == world["vendor"].id
    assert row.resource_id == str(coordinated["submission_id"])


async def test_saying_it_twice_keeps_the_first_time(client, session, coordinated, world):
    url = READY.format(coordinated["submission_id"])
    first = await client.post(url, headers=proxy_headers(world["vendor_pem"]))
    second = await client.post(url, headers=proxy_headers(world["vendor_pem"]))

    assert second.status_code == 200
    assert second.json()["vendor_ready_at"] == first.json()["vendor_ready_at"]
    assert len(await audit_rows(session, "embargo.vendor_ready")) == 1


@pytest.mark.requirement("SF-111")
async def test_another_vendor_gets_exactly_what_an_absent_embargo_gets(
    client, session, coordinated, world
):
    other = proxy_headers(world["other_vendor_pem"])

    named_elsewhere = await client.post(READY.format(coordinated["submission_id"]), headers=other)
    absent = await client.post(READY.format(uuid.uuid4()), headers=other)

    assert named_elsewhere.status_code == absent.status_code == 404
    assert named_elsewhere.content == absent.content
    assert NOT_AWAITING_YOU in named_elsewhere.text
    assert (await embargo_of(session, coordinated["submission_id"])).vendor_ready_at is None


@pytest.mark.requirement("SF-111")
async def test_a_firm_that_is_not_a_vendor_cannot_signal(client, session, coordinated, world):
    refused = await client.post(
        READY.format(coordinated["submission_id"]),
        headers=proxy_headers(world["contributor_pem"]),
    )

    assert refused.status_code == 403
    assert (await embargo_of(session, coordinated["submission_id"])).vendor_ready_at is None


@pytest.mark.requirement("SF-111")
async def test_a_released_embargo_is_no_longer_waiting_for_the_vendor(
    client, session, coordinated, world
):
    released = await client.post(
        f"{API}/{coordinated['submission_id']}/embargo/release", json={}, headers=world["editor"]
    )
    assert released.status_code == 200, released.text

    late = await client.post(
        READY.format(coordinated["submission_id"]), headers=proxy_headers(world["vendor_pem"])
    )
    listing = await client.get(AWAITING, headers=proxy_headers(world["vendor_pem"]))

    assert late.status_code == 404
    assert listing.json() == []
    # Refused at the write, not only in the answer: the route's own re-read
    # also filters released embargoes, and once hid a write that went through.
    assert (await embargo_of(session, coordinated["submission_id"])).vendor_ready_at is None
    assert await audit_rows(session, "embargo.vendor_ready") == []


@pytest.mark.first_line_only
async def test_a_vendor_lists_only_the_embargoes_naming_it(client, coordinated, world):
    own = await client.get(AWAITING, headers=proxy_headers(world["vendor_pem"]))
    other = await client.get(AWAITING, headers=proxy_headers(world["other_vendor_pem"]))

    assert [item["submission_id"] for item in own.json()] == [str(coordinated["submission_id"])]
    assert other.json() == []


# ---------------------------------------------------------------------------
# The editor's release, the clock, the hold and the extension
# ---------------------------------------------------------------------------
async def test_an_editor_releases_after_the_vendor_is_ready(client, coordinated, world):
    await client.post(
        READY.format(coordinated["submission_id"]), headers=proxy_headers(world["vendor_pem"])
    )

    released = await client.post(
        f"{API}/{coordinated['submission_id']}/embargo/release", json={}, headers=world["editor"]
    )

    assert released.status_code == 200, released.text
    assert "course-of-action" in await reader_sees(client, world)


async def test_the_backstop_releases_by_the_clock(session, coordinated):
    due = (await embargo_of(session, coordinated["submission_id"])).release_at

    released = await sweep_due_embargoes(session, TEST_ATTRIBUTION_KEY, now=due + DAY)

    assert released == 1
    assert (await embargo_of(session, coordinated["submission_id"])).status is (
        EmbargoStatus.RELEASED
    )


@pytest.mark.requirement("SF-111")
async def test_the_sweeper_holds_a_coordinated_embargo_whose_content_no_longer_passes(
    session, world, coordinated
):
    """Its backstop is a timer to the clock, so the rules are checked before it arrives."""
    due = (await embargo_of(session, coordinated["submission_id"])).release_at
    await seed(
        session,
        world["isac_org"],
        vulnerability_raw(coordinated["target"], cve_status="requested", modified=LATER),
        circle=world["circle"],
    )

    await sweep_due_embargoes(session, TEST_ATTRIBUTION_KEY)

    embargo = await embargo_of(session, coordinated["submission_id"])
    assert embargo.policy is EmbargoPolicy.MANUAL
    assert embargo.vendor_org_id == world["vendor"].id, "a hold forgets the vendor"
    assert await readable_rows(session, coordinated["submission_id"], due + DAY) == 0


@pytest.mark.requirement("SF-111")
async def test_extending_a_backstop_needs_a_reason(client, session, coordinated, world):
    later = (dt.datetime.now(dt.UTC) + 60 * DAY).isoformat()
    url = f"{API}/{coordinated['submission_id']}/embargo/extend"
    body = {"circle_ids": [str(uuid.uuid4())], "release_at": later}

    refused = await client.post(url, json=body, headers=world["editor"])
    extended = await client.post(
        url, json={**body, "reason": "vendor asked for two more weeks"}, headers=world["editor"]
    )

    assert refused.status_code == 409
    assert "reason" in refused.json()["title"]
    assert extended.status_code == 200, extended.text
    assert (await embargo_of(session, coordinated["submission_id"])).policy is (
        EmbargoPolicy.COORDINATED
    )


async def test_extending_a_held_coordinated_embargo_puts_it_back_on_its_backstop(
    client, session, world, coordinated
):
    await seed(
        session,
        world["isac_org"],
        vulnerability_raw(coordinated["target"], cve_status="requested", modified=LATER),
        circle=world["circle"],
    )
    await sweep_due_embargoes(session, TEST_ATTRIBUTION_KEY)

    extended = await client.post(
        f"{API}/{coordinated['submission_id']}/embargo/extend",
        json={
            "circle_ids": [str(uuid.uuid4())],
            "release_at": (dt.datetime.now(dt.UTC) + 40 * DAY).isoformat(),
            "reason": "disclosure confirmed again",
        },
        headers=world["editor"],
    )

    assert extended.status_code == 200, extended.text
    assert (await embargo_of(session, coordinated["submission_id"])).policy is (
        EmbargoPolicy.COORDINATED
    )


# ---------------------------------------------------------------------------
# The portal: the editor's view and button
# ---------------------------------------------------------------------------
async def signed_in_editor(client, isac_org, make_cert, make_operator) -> str:
    pem, _ = await make_cert(isac_org)
    editor, secret = await make_operator(
        isac_org, roles=(OperatorRole.ISAC_EDITOR, OperatorRole.SYSTEM_ADMIN)
    )
    await sign_in(client, editor, secret, pem)
    return pem


@pytest.mark.requirement("SF-111")
async def test_the_status_page_tells_the_editors_the_vendor_is_ready(
    client, coordinated, world, isac_org, make_cert, make_operator
):
    await client.post(
        READY.format(coordinated["submission_id"]), headers=proxy_headers(world["vendor_pem"])
    )
    pem = await signed_in_editor(client, isac_org, make_cert, make_operator)

    page = await client.get("/portal/admin/status", headers=proxy_headers(pem))

    assert page.status_code == 200
    assert f'data-vendor-ready="{coordinated["submission_id"]}"' in page.text
    assert "gateway-systems" in page.text


@pytest.mark.requirement("SF-111")
async def test_an_editor_releases_from_the_submission_page(
    client, coordinated, world, isac_org, make_cert, make_operator
):
    pem = await signed_in_editor(client, isac_org, make_cert, make_operator)
    page = await client.get(
        f"/portal/submissions/{coordinated['submission_id']}", headers=proxy_headers(pem)
    )
    assert re.search(r'action="[^"]*/release_embargo"', page.text), "no release button"

    released = await client.post(
        f"/portal/submissions/{coordinated['submission_id']}/release_embargo",
        data={"csrf_token": csrf(client), "reason": "vendor shipped the fix"},
        headers=proxy_headers(pem),
    )

    assert released.status_code == 303
    assert "course-of-action" in await reader_sees(client, world)


@pytest.mark.requirement("SF-111")
async def test_a_reviewer_who_is_not_an_editor_cannot_release_from_the_portal(
    client, session, coordinated, world, isac_org, make_cert, make_operator
):
    """The service releases whatever it is asked to; the door is the editor check."""
    pem, _ = await make_cert(isac_org)
    analyst, secret = await make_operator(isac_org, roles=(OperatorRole.ISAC_ANALYST,))
    await sign_in(client, analyst, secret, pem)

    refused = await client.post(
        f"/portal/submissions/{coordinated['submission_id']}/release_embargo",
        data={"csrf_token": csrf(client), "reason": "not mine to decide"},
        headers=proxy_headers(pem),
    )

    assert refused.status_code == 403
    assert (await embargo_of(session, coordinated["submission_id"])).status is (
        EmbargoStatus.PENDING
    )
    assert "course-of-action" not in await reader_sees(client, world)
