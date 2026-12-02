"""Lead time: a member's own statement, and the ISAC's sector median withheld below k."""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import replace

import pytest

from aivs_schemas.enums import PostureStatus
from aivs_server.db.models import OrgPosture
from aivs_server.services.lead_time import ItemLead, Quarter, item_lead, summarise
from aivs_server.services.readiness import Availability, Readiness, has_something_to_do
from aivs_server.services.telemetry import K_ANONYMITY
from tests.conftest import proxy_headers
from tests.unit.sharing import intel, relates, sdo, share, vulnerability_intel

NOW = dt.datetime.now(dt.UTC)
THIS_QUARTER = Quarter(NOW.year, (NOW.month - 1) // 3 + 1)
SEEN = dt.datetime(2026, 7, 10, 12, 0, tzinfo=dt.UTC)


# ---------------------------------------------------------------------------
# Arithmetic
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("text", "start", "end"),
    [
        ("2026Q1", dt.datetime(2026, 1, 1, tzinfo=dt.UTC), dt.datetime(2026, 4, 1, tzinfo=dt.UTC)),
        ("2026q3", dt.datetime(2026, 7, 1, tzinfo=dt.UTC), dt.datetime(2026, 10, 1, tzinfo=dt.UTC)),
        ("2026Q4", dt.datetime(2026, 10, 1, tzinfo=dt.UTC), dt.datetime(2027, 1, 1, tzinfo=dt.UTC)),
    ],
)
def test_a_quarter_is_three_calendar_months_in_utc(text, start, end):
    quarter = Quarter.parse(text)
    assert (quarter.start, quarter.end) == (start, end)


@pytest.mark.parametrize("text", ["2026", "2026Q5", "2026Q0", "Q3", "26Q3x", ""])
def test_anything_else_is_not_a_quarter(text):
    with pytest.raises(ValueError, match="not a quarter"):
        Quarter.parse(text)


def _version(**body: object) -> dict:
    return sdo("vulnerability", name="v", extensions=vulnerability_intel(**body))


def test_a_lead_is_days_from_first_seen_to_the_public_date():
    lead = item_lead(
        "vulnerability--x",
        "x",
        SEEN,
        [_version(nvd_published="2026-07-14", kev_date_added="2026-07-01")],
        something_to_do=False,
    )
    assert lead.nvd_lead_days == 3.5  # 12:00 on the 10th to midnight on the 14th
    assert lead.kev_lead_days == -9.5  # KEV listed it before the member saw it


def test_the_earliest_date_any_visible_version_states_is_the_public_date():
    versions = [
        _version(),
        _version(kev_date_added="2026-07-20"),
        _version(kev_date_added="2026-07-15"),
    ]
    lead = item_lead("vulnerability--x", "x", SEEN, versions, something_to_do=False)
    assert lead.kev_lead_days == 4.5
    assert lead.nvd_lead_days is None  # not on NVD yet


def test_a_statement_counts_leads_and_takes_the_median_of_known_ones():
    def item(nvd: float | None, kev: float | None) -> ItemLead:
        return ItemLead("vulnerability--x", "x", SEEN, nvd, kev, has_something_to_do=nvd == 3.0)

    statement = summarise(
        Quarter(2026, 3), [item(3.0, None), item(-1.0, 2.0), item(10.0, -4.0), item(None, None)], 2
    )
    assert (statement.relevant, statement.before_nvd, statement.before_kev, statement.actioned) == (
        4,
        2,
        1,
        2,
    )
    assert statement.median_days_ahead_of_nvd == 3.0
    assert statement.with_something_to_do == 1


_NOTHING = Readiness(
    remediation=Availability.UNAVAILABLE,
    mitigation=Availability.UNAVAILABLE,
    detection=Availability.UNAVAILABLE,
    validation=Availability.UNAVAILABLE,
    scoping=Availability.UNAVAILABLE,
)


@pytest.mark.requirement("SF-109")
@pytest.mark.parametrize(
    "group", ["remediation", "mitigation", "detection", "validation", "scoping"]
)
def test_any_group_available_is_something_to_do(group):
    assert not has_something_to_do(_NOTHING)
    assert has_something_to_do(replace(_NOTHING, **{group: Availability.AVAILABLE}))


@pytest.mark.requirement("SF-109")
@pytest.mark.parametrize("answer", [Availability.NONE_AVAILABLE, Availability.LAPSED])
def test_no_fix_stated_or_a_lapsed_claim_is_nothing_to_do(answer):
    assert not has_something_to_do(replace(_NOTHING, remediation=answer, mitigation=answer))


# ---------------------------------------------------------------------------
# A member's own statement, through the real path
# ---------------------------------------------------------------------------
@pytest.fixture
async def shared(client, isac, make_org, make_cert, make_circle, join_circle):
    _isac_org, isac_headers = isac
    vendor = await make_org("lead-vendor")
    vendor_pem, _ = await make_cert(vendor)
    reader = await make_org("lead-reader")
    reader_pem, _ = await make_cert(reader)
    circle = await make_circle("lead")
    for org in (vendor, reader):
        await join_circle(org, circle)
    in_three_days = (NOW + dt.timedelta(days=3)).date().isoformat()
    vulnerability = sdo(
        "vulnerability",
        name="Ahead of NVD",
        extensions=vulnerability_intel(nvd_published=in_three_days),
    )
    await share(client, vendor_pem, isac_headers, [vulnerability], [circle.id])
    return {
        "reader": reader,
        "circle": circle,
        "vendor": vendor,
        "vendor_pem": vendor_pem,
        "reader_headers": proxy_headers(reader_pem),
        "vendor_headers": proxy_headers(vendor_pem),
        "isac": isac_headers,
        "vulnerability": vulnerability["id"],
    }


def statement_url(org_id: uuid.UUID, quarter: Quarter | str = THIS_QUARTER) -> str:
    return f"/api/v1/organizations/{org_id}/lead-time?quarter={quarter}"


@pytest.mark.db
async def test_a_member_reads_its_own_lead_and_what_it_actioned(client, shared, session):
    session.add(
        OrgPosture(
            org_id=shared["reader"].id,
            vulnerability_stix_id=shared["vulnerability"],
            status=PostureStatus.FIXED,
            detection_deployed=False,
        )
    )
    await session.commit()
    response = await client.get(
        statement_url(shared["reader"].id), headers=shared["reader_headers"]
    )
    assert response.status_code == 200, response.text
    statement = response.json()
    assert (statement["relevant"], statement["before_nvd"], statement["actioned"]) == (1, 1, 1)
    assert 2.0 <= statement["median_days_ahead_of_nvd"] <= 3.0


@pytest.mark.db
async def test_an_open_posture_is_not_counted_as_actioned(client, shared, session):
    session.add(
        OrgPosture(
            org_id=shared["reader"].id,
            vulnerability_stix_id=shared["vulnerability"],
            status=PostureStatus.UNDER_INVESTIGATION,
            detection_deployed=False,
        )
    )
    await session.commit()
    response = await client.get(
        statement_url(shared["reader"].id), headers=shared["reader_headers"]
    )
    assert response.json()["actioned"] == 0


@pytest.mark.db
@pytest.mark.requirement("SF-109")
async def test_a_members_statement_counts_the_pages_that_say_what_to_do(client, shared, isac):
    url, headers = statement_url(shared["reader"].id), shared["reader_headers"]
    before = (await client.get(url, headers=headers)).json()

    fix = sdo("course-of-action", name="Upgrade to 4.2", extensions=intel(category="vendor_fix"))
    vulnerability = {"type": "vulnerability", "id": shared["vulnerability"]}
    _isac_org, isac_headers = isac
    await share(
        client,
        shared["vendor_pem"],
        isac_headers,
        [fix, relates(fix, vulnerability, "remediates")],
        [shared["circle"].id],
    )
    after = (await client.get(url, headers=headers)).json()

    assert (before["relevant"], before["with_something_to_do"]) == (1, 0)
    assert (after["relevant"], after["with_something_to_do"]) == (1, 1)
    assert [item["has_something_to_do"] for item in after["items"]] == [True]


@pytest.mark.db
@pytest.mark.requirement("SF-109")
@pytest.mark.first_line_only
async def test_a_fix_shared_in_a_circle_the_member_is_not_in_does_not_count_for_it(
    client, shared, isac, make_circle, join_circle
):
    _isac_org, isac_headers = isac
    elsewhere = await make_circle("lead-elsewhere")
    await join_circle(shared["vendor"], elsewhere)
    fix = sdo("course-of-action", name="Upgrade to 4.2", extensions=intel(category="vendor_fix"))
    vulnerability = {"type": "vulnerability", "id": shared["vulnerability"]}
    await share(
        client,
        shared["vendor_pem"],
        isac_headers,
        [fix, relates(fix, vulnerability, "remediates")],
        [elsewhere.id],
    )

    statement = (
        await client.get(statement_url(shared["reader"].id), headers=shared["reader_headers"])
    ).json()

    assert (statement["relevant"], statement["with_something_to_do"]) == (1, 0)


@pytest.mark.db
async def test_another_quarter_holds_nothing_from_this_one(client, shared):
    response = await client.get(
        statement_url(shared["reader"].id, "2020Q1"), headers=shared["reader_headers"]
    )
    assert response.json()["relevant"] == 0


@pytest.mark.db
@pytest.mark.requirement("SF-70")
@pytest.mark.parametrize("asker", ["vendor_headers", "isac"])
async def test_nobody_else_reads_a_members_statement_the_isac_included(client, shared, asker):
    theirs = await client.get(statement_url(shared["reader"].id), headers=shared[asker])
    nobodys = await client.get(statement_url(uuid.uuid4()), headers=shared[asker])
    assert theirs.status_code == nobodys.status_code == 404
    assert theirs.content == nobodys.content


# ---------------------------------------------------------------------------
# The ISAC's sector median
# ---------------------------------------------------------------------------
async def _distribute_with_nvd(
    session, publish, org, circle, count: int, *, date_added: dt.datetime | None = None
) -> None:
    for number in range(count):
        _submission, stix_object, _distribution = await publish(
            org, circle, name=f"Sector {number}", date_added=date_added
        )
        public = (NOW + dt.timedelta(days=number + 1)).date().isoformat()
        stix_object.raw = stix_object.raw | {
            "extensions": vulnerability_intel(nvd_published=public)
        }
        await session.commit()


@pytest.mark.db
@pytest.mark.parametrize(("items", "shown"), [(K_ANONYMITY - 1, False), (K_ANONYMITY, True)])
async def test_the_sector_median_is_withheld_below_k(
    client, isac, session, publish, make_org, make_circle, items, shown
):
    _isac_org, isac_headers = isac
    org = await make_org("sector-vendor")
    circle = await make_circle("sector")
    await _distribute_with_nvd(session, publish, org, circle, items)
    response = await client.get(
        f"/api/v1/lead-time/sector?quarter={THIS_QUARTER}", headers=isac_headers
    )
    assert response.status_code == 200, response.text
    figures = response.json()
    assert (figures["median_days_ahead_of_nvd"] is not None) is shown
    assert (figures["compared_with_nvd"] is not None) is shown


@pytest.mark.db
async def test_content_still_under_embargo_is_not_in_the_sector_median(
    client, isac, session, publish, make_org, make_circle
):
    _isac_org, isac_headers = isac
    org = await make_org("sector-embargoed")
    circle = await make_circle("sector-embargoed")
    release = min(NOW + dt.timedelta(hours=1), THIS_QUARTER.end - dt.timedelta(seconds=1))
    await _distribute_with_nvd(session, publish, org, circle, K_ANONYMITY, date_added=release)
    response = await client.get(
        f"/api/v1/lead-time/sector?quarter={THIS_QUARTER}", headers=isac_headers
    )
    assert response.json()["median_days_ahead_of_nvd"] is None


async def _publish_fixed(
    session, publish, org, circle, *, date_added: dt.datetime | None = None
) -> None:
    """Publish one vulnerability and a vendor fix linked to it, the fix at ``date_added``."""
    _submission, vulnerability, _distribution = await publish(org, circle, name="Fixed")
    _submission, fix, _distribution = await publish(
        org, circle, stix_type="course-of-action", name="Fix", date_added=date_added
    )
    fix.remediation_category = "vendor_fix"
    _submission, link, _distribution = await publish(
        org, circle, stix_type="relationship", name="link", date_added=date_added
    )
    link.raw = link.raw | {
        "relationship_type": "remediates",
        "source_ref": fix.stix_id,
        "target_ref": vulnerability.stix_id,
    }
    await session.commit()


async def _sector(client, isac_headers) -> dict:
    response = await client.get(
        f"/api/v1/lead-time/sector?quarter={THIS_QUARTER}", headers=isac_headers
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.db
@pytest.mark.requirement("SF-109")
@pytest.mark.parametrize(("fixed", "shown"), [(K_ANONYMITY - 1, False), (K_ANONYMITY, True)])
async def test_the_sector_counts_pages_with_something_to_do_withheld_below_k(
    client, isac, session, publish, make_org, make_circle, fixed, shown
):
    _isac_org, isac_headers = isac
    org = await make_org("sector-fixed")
    circle = await make_circle("sector-fixed")
    for _ in range(fixed):
        await _publish_fixed(session, publish, org, circle)

    figures = await _sector(client, isac_headers)

    expected = (fixed, fixed) if shown else (None, None)
    assert (figures["advisories"], figures["with_something_to_do"]) == expected


@pytest.mark.db
@pytest.mark.requirement("SF-109")
async def test_a_fix_still_under_embargo_is_not_yet_something_to_do(
    client, isac, session, publish, make_org, make_circle
):
    _isac_org, isac_headers = isac
    org = await make_org("sector-fix-embargoed")
    circle = await make_circle("sector-fix-embargoed")
    later = min(NOW + dt.timedelta(hours=1), THIS_QUARTER.end - dt.timedelta(seconds=1))
    for _ in range(K_ANONYMITY):
        await _publish_fixed(session, publish, org, circle, date_added=later)

    figures = await _sector(client, isac_headers)

    assert (figures["advisories"], figures["with_something_to_do"]) == (K_ANONYMITY, 0)


@pytest.mark.db
async def test_a_member_does_not_read_the_sector_median(client, shared):
    response = await client.get(
        f"/api/v1/lead-time/sector?quarter={THIS_QUARTER}", headers=shared["reader_headers"]
    )
    assert response.status_code == 404
