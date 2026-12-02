"""Visibility is compared on one clock, the database's (R-P1, L-P3).

``date_added``, a reader's "now", the cursors readers hand out, and the edges
of a membership interval are all compared with one another. They were read
from each app replica's own clock, so two replicas that disagreed -- or one NTP
step -- could stamp a row below a cursor already issued (never delivered), show
an embargo early, or close a membership an hour late. Each test here skews the
Python clock of one module by an hour and shows that what it stamps or reads
follows the database regardless. The pair in each case is the same operation
on an honest clock, which the rest of the suite already exercises.
"""

from __future__ import annotations

import ast
import datetime as dt
import types
from typing import Any

import pytest
from sqlalchemy import select, update

from aivs_schemas.enums import OrgType, SubmissionState
from aivs_server.api import admin as admin_api
from aivs_server.db import models
from aivs_server.db.clock import database_now
from aivs_server.portal import routes as portal_routes
from aivs_server.services import circles as circles_service
from aivs_server.services import distribution as distribution_service
from aivs_server.services import embargo as embargo_service
from aivs_server.services import member_staff_writes
from aivs_server.services import submissions as submissions_service
from aivs_server.services.circles import reconcile_circle
from aivs_server.services.distribution import distribute_submission
from aivs_server.services.embargo import (
    EmbargoError,
    extend_embargo,
    release_embargo_now,
    sweep_due_embargoes,
)
from aivs_server.services.submissions import record_transition
from aivs_server.taxii import router as taxii_router
from tests.conftest import TEST_ATTRIBUTION_KEY, proxy_headers
from tests.unit.test_portal import make_operator as make_portal_operator
from tests.unit.test_portal import sign_in

pytestmark = pytest.mark.db

HOUR = dt.timedelta(hours=1)
#: How far a stamp may sit from the database clock and still count as read from
#: it: generous for a slow CI host, far inside the hour of skew.
CLOSE = dt.timedelta(minutes=1)


def skew_clock(monkeypatch: pytest.MonkeyPatch, module: types.ModuleType, offset: dt.timedelta):
    """Make ``module``'s ``dt.datetime.now`` run ``offset`` away from the host clock."""
    real = dt.datetime

    class Skewed(real):
        @classmethod
        def now(cls, tz: Any = None) -> Any:
            return real.now(tz) + offset

    fake = types.SimpleNamespace(**{name: getattr(dt, name) for name in dir(dt) if name[0] != "_"})
    fake.datetime = Skewed
    # ``raising=False``: a module that no longer reads the app clock has no ``dt``
    # to replace, which is the property these tests are after, not a reason to
    # stop testing it.
    monkeypatch.setattr(module, "dt", fake, raising=False)


def close_to(stamp: dt.datetime, reference: dt.datetime) -> bool:
    return abs(stamp - reference) < CLOSE


# ---------------------------------------------------------------------------
# Writers of date_added
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-10")
async def test_distribution_stamps_date_added_on_the_database_clock(
    session, monkeypatch, isac_ctx, make_validated, make_circle
):
    circle = await make_circle("sector")
    submission = await session.get(models.Submission, await make_validated("finding"))
    skew_clock(monkeypatch, distribution_service, -HOUR)

    before = await database_now(session)
    result = await distribute_submission(
        session,
        isac_ctx,
        submission,
        key=TEST_ATTRIBUTION_KEY,
        circle_ids=[circle.id],
        vendor_org_id=None,
    )

    assert result.date_added > before, "stamped below an instant the database had passed"
    assert close_to(result.date_added, before)


@pytest.fixture
async def embargoed(session, isac_ctx, make_validated, make_circle):
    """A distribution held three days out: ``(submission_id, circle)``."""
    circle = await make_circle("sector")
    submission = await session.get(models.Submission, await make_validated("held"))
    release_at = dt.datetime.now(dt.UTC) + dt.timedelta(days=3)
    await distribute_submission(
        session,
        isac_ctx,
        submission,
        circle_ids=[circle.id],
        release_at=release_at,
        key=TEST_ATTRIBUTION_KEY,
        vendor_org_id=None,
    )
    await session.commit()
    return submission.id, circle


@pytest.mark.requirement("SF-10")
async def test_early_release_stamps_on_the_database_clock(
    session, monkeypatch, isac_ctx, embargoed
):
    """An app clock an hour behind released the rows an hour into the past,
    below every cursor members had been handed in that hour."""
    submission_id, _circle = embargoed
    skew_clock(monkeypatch, embargo_service, -HOUR)

    before = await database_now(session)
    embargo = await release_embargo_now(
        session, isac_ctx, key=TEST_ATTRIBUTION_KEY, submission_id=submission_id
    )
    stamps = (
        await session.execute(
            select(models.Distribution.date_added).where(
                models.Distribution.submission_id == submission_id
            )
        )
    ).scalars()

    assert embargo.released_at is not None
    assert embargo.released_at > before
    assert all(stamp == embargo.released_at for stamp in stamps)


async def test_an_extension_on_a_lagging_app_clock_cannot_retract_released_content(
    session, monkeypatch, isac_ctx, embargoed
):
    """Released a minute ago by the database's clock; an hour in the future by
    a replica's. Deciding on the replica's moved content members already held
    back into the future."""
    submission_id, _circle = embargoed
    elapsed = await database_now(session) - dt.timedelta(minutes=1)
    await session.execute(
        update(models.Distribution)
        .where(models.Distribution.submission_id == submission_id)
        .values(date_added=elapsed)
    )
    await session.execute(
        update(models.Embargo)
        .where(models.Embargo.submission_id == submission_id)
        .values(release_at=elapsed)
    )
    await session.commit()
    skew_clock(monkeypatch, embargo_service, -HOUR)

    with pytest.raises(EmbargoError, match="already passed"):
        await extend_embargo(
            session,
            isac_ctx,
            submission_id=submission_id,
            release_at=dt.datetime.now(dt.UTC) + dt.timedelta(days=10),
        )
    await session.rollback()

    stamps = set(
        (
            await session.execute(
                select(models.Distribution.date_added).where(
                    models.Distribution.submission_id == submission_id
                )
            )
        ).scalars()
    )
    assert stamps == {elapsed}


async def test_the_sweeper_decides_what_is_due_on_the_database_clock(
    session, monkeypatch, embargoed
):
    """Due a minute ago by the database; an hour off by a lagging replica."""
    submission_id, _circle = embargoed
    elapsed = await database_now(session) - dt.timedelta(minutes=1)
    await session.execute(
        update(models.Distribution)
        .where(models.Distribution.submission_id == submission_id)
        .values(date_added=elapsed)
    )
    await session.execute(
        update(models.Embargo)
        .where(models.Embargo.submission_id == submission_id)
        .values(release_at=elapsed)
    )
    await session.commit()
    skew_clock(monkeypatch, embargo_service, -HOUR)

    assert await sweep_due_embargoes(session, TEST_ATTRIBUTION_KEY) == 1


# ---------------------------------------------------------------------------
# Readers
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-10")
@pytest.mark.first_line_only
async def test_a_reader_ahead_of_the_writers_neither_shows_an_embargo_nor_skips_a_row(
    client,
    session,
    monkeypatch,
    make_org,
    make_cert,
    make_circle,
    join_circle,
    make_collection,
    publish,
):
    """A replica an hour fast served an embargo due in half an hour, and handed
    out its stamp as the cursor; the next distribution, stamped on an honest
    clock below that cursor, was never delivered to that member."""
    member = await make_org("meridian-global", org_type=OrgType.GSIB)
    pem, _ = await make_cert(member)
    circle = await make_circle("sector")
    await join_circle(member, circle)
    collection = await make_collection(circle)
    publisher = await make_org("atlantic-clearing", org_type=OrgType.GSIB)
    url = f"/taxii2/aivs/collections/{collection.id}/objects/"
    await publish(
        publisher,
        circle,
        name="embargoed",
        date_added=await database_now(session) + dt.timedelta(minutes=30),
    )
    skew_clock(monkeypatch, taxii_router, HOUR)

    first = await client.get(url, headers=proxy_headers(pem))
    await publish(
        publisher,
        circle,
        name="distributed next",
        date_added=await database_now(session) + dt.timedelta(milliseconds=1),
    )
    cursor = first.headers.get("X-TAXII-Date-Added-Last")
    second = await client.get(
        url, params={"added_after": cursor} if cursor else {}, headers=proxy_headers(pem)
    )

    assert first.status_code == 200
    assert "embargoed" not in {item["name"] for item in first.json().get("objects", [])}
    assert {item["name"] for item in second.json().get("objects", [])} == {"distributed next"}


@pytest.mark.first_line_only
async def test_the_portal_dashboard_lists_no_embargo_early_on_a_fast_clock(
    client,
    session,
    monkeypatch,
    secret_box,
    make_org,
    make_cert,
    make_circle,
    join_circle,
    publish,
):
    org = await make_org("meridian-global", org_type=OrgType.GSIB)
    pem, _ = await make_cert(org)
    operator, secret = await make_portal_operator(session, secret_box, org)
    circle = await make_circle("sector")
    await join_circle(org, circle)
    publisher = await make_org("atlantic-clearing", org_type=OrgType.GSIB)
    now = await database_now(session)
    await publish(publisher, circle, name="already shared", date_added=now - HOUR)
    await publish(publisher, circle, name="held for half an hour", date_added=now + HOUR / 2)
    await sign_in(client, operator, secret, pem)
    skew_clock(monkeypatch, portal_routes, HOUR)

    dashboard = await client.get("/portal/", headers=proxy_headers(pem))

    assert dashboard.status_code == 200
    assert "already shared" in dashboard.text
    assert "held for half an hour" not in dashboard.text


# ---------------------------------------------------------------------------
# Membership intervals (L-P3)
# ---------------------------------------------------------------------------
async def test_a_removal_on_a_fast_app_clock_withholds_the_gap_and_allows_a_rejoin(
    client,
    session,
    monkeypatch,
    isac,
    make_org,
    make_cert,
    make_circle,
    join_circle,
    make_collection,
    publish,
):
    """The interval closed an hour in the future: the member could not be re-added
    for that hour (the new interval overlapped it), and once it was, the hour it
    was out would have been readable."""
    _isac_org, isac_headers = isac
    member = await make_org("meridian-global", org_type=OrgType.GSIB)
    pem, _ = await make_cert(member)
    circle = await make_circle("sector")
    await join_circle(member, circle)
    collection = await make_collection(circle)
    publisher = await make_org("atlantic-clearing", org_type=OrgType.GSIB)
    await publish(publisher, circle, name="before", date_added=await database_now(session) - HOUR)
    skew_clock(monkeypatch, admin_api, HOUR)

    removed = await client.delete(
        f"/api/v1/circles/{circle.id}/members/{member.id}", headers=isac_headers
    )
    await publish(
        publisher,
        circle,
        name="while out",
        date_added=await database_now(session) + dt.timedelta(milliseconds=1),
    )
    rejoined = await client.post(
        f"/api/v1/circles/{circle.id}/members",
        json={"org_ids": [str(member.id)]},
        headers=isac_headers,
    )
    await publish(
        publisher,
        circle,
        name="after rejoining",
        date_added=await database_now(session) + dt.timedelta(milliseconds=1),
    )
    feed = await client.get(
        f"/taxii2/aivs/collections/{collection.id}/objects/", headers=proxy_headers(pem)
    )

    assert (removed.status_code, rejoined.status_code) == (204, 204), rejoined.text
    names = {item["name"] for item in feed.json().get("objects", [])}
    assert names == {"before", "after rejoining"}


async def test_a_rule_opens_and_closes_membership_on_the_database_clock(
    session, monkeypatch, make_org, make_circle
):
    circle = await make_circle("section9")
    circle.auto_member_org_types = ["section9"]
    org = await make_org("regional-bank", org_type=OrgType.SECTION9)
    await session.commit()
    skew_clock(monkeypatch, circles_service, HOUR)

    await reconcile_circle(session, None, circle=circle)
    await session.commit()
    org.org_type = OrgType.GSIB
    await session.flush()
    await reconcile_circle(session, None, circle=circle)
    await session.commit()

    reference = await database_now(session)
    row = (
        await session.execute(
            select(models.CircleMembership).where(models.CircleMembership.org_id == org.id)
        )
    ).scalar_one()
    assert close_to(row.joined_at, reference)
    assert row.left_at is not None
    assert close_to(row.left_at, reference), "the interval closed on the app's clock"


async def test_quarantine_and_reconnection_stamp_the_database_clock(
    client, session, monkeypatch, isac, make_org, make_cert, make_circle, join_circle, ca
):
    """The quarantine's start is the edge of the gap a new interval withholds."""
    _isac_org, isac_headers = isac
    member = await make_org("meridian-global", org_type=OrgType.GSIB)
    await make_cert(member)
    circle = await make_circle("sector")
    await join_circle(member, circle)
    skew_clock(monkeypatch, admin_api, HOUR)
    skew_clock(monkeypatch, member_staff_writes, HOUR)

    quarantined = await client.post(
        f"/api/v1/orgs/{member.id}/quarantine",
        json={"reason": "collector host compromised"},
        headers=isac_headers,
    )
    fresh_pem, _fp, _cert = ca.issue("meridian-global-after-incident")
    registered = await client.post(
        f"/api/v1/orgs/{member.id}/certificates",
        json={"certificate_pem": fresh_pem},
        headers=isac_headers,
    )
    reconnected = await client.post(
        f"/api/v1/orgs/{member.id}/reconnect",
        json={"reason": "collector rebuilt", "backlog": "new_interval"},
        headers=isac_headers,
    )

    assert (quarantined.status_code, registered.status_code, reconnected.status_code) == (
        200,
        201,
        200,
    ), reconnected.text
    reference = await database_now(session)
    intervals = (
        (
            await session.execute(
                select(models.CircleMembership)
                .where(models.CircleMembership.org_id == member.id)
                .order_by(models.CircleMembership.joined_at)
            )
        )
        .scalars()
        .all()
    )
    closed, reopened = intervals
    assert closed.left_at is not None
    assert close_to(closed.left_at, reference), "the gap began on the app's clock"
    assert close_to(reopened.joined_at, reference), "the new interval began on the app's clock"


@pytest.mark.requirement("SF-66")
async def test_distributed_at_is_stamped_on_the_database_clock(
    session, monkeypatch, isac_ctx, make_validated, make_circle
):
    """The hourly allowance compares distributed_at with a database "now"."""
    submission = await session.get(models.Submission, await make_validated("finding"))
    skew_clock(monkeypatch, submissions_service, HOUR)

    await record_transition(session, isac_ctx, submission, SubmissionState.DISTRIBUTED, reason=None)

    assert close_to(submission.distributed_at, await database_now(session))


# ---------------------------------------------------------------------------
# Every door, including ones written later
# ---------------------------------------------------------------------------
#: Calls that pass the app's clock as ``now`` on purpose: none of them decides
#: what content a caller may see. Each names its callee and why; anything not
#: here must take ``now`` from ``database_now``.
_APP_CLOCK_ALLOWED: dict[tuple[str, str], str] = {
    (
        "api/acknowledgments.py",
        "assert_own_receipt",
    ): "sets the receipt's day; delivery is checked without it",
    ("api/admin.py", "pause_distribution"): "stamps when an operator paused",
    ("api/contributions.py", "confirm_proxy_filing"): "the proxy-filing confirmation window",
    ("auth/deps.py", "resolve_sso_session"): "session expiry, not content",
    ("auth/deps.py", "resolve_session"): "session expiry, not content",
    ("auth/deps.py", "extract_client_certificate"): "the certificate's validity window",
    ("auth/staff_auth.py", "authenticate_operator"): "the lockout window, not content",
    ("auth/staff_auth.py", "establish_session"): "session lifetime, not content",
    ("auth/staff_auth.py", "revoke_session"): "stamps when a session ended",
    ("auth/staff_auth.py", "revoke_sessions_for_certificate"): "stamps when sessions ended",
    ("main.py", "dispatch_pending"): "webhook retry schedule; the notice was queued earlier",
    ("main.py", "dispatch_pending_email"): "email retry schedule; the notice was queued earlier",
    ("api/meta.py", "report"): "component heartbeats for /readyz",
    ("main.py", "run_detections"): "detection windows over the audit log",
    ("main.py", "fetch_claimed_domains"): "the Salesforce sign-in assertion's expiry",
    ("portal/admin_routes.py", "gather_status"): "the status page's own timestamps",
    ("portal/sso_routes.py", "sign_in_federated"): "session lifetime, not content",
}


def _app_clock_calls(source: str) -> list[str]:
    """Callees given ``now=dt.datetime.now(...)`` in ``source``."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            value = keyword.value
            if (
                keyword.arg == "now"
                and isinstance(value, ast.Call)
                and ast.unparse(value.func) == "dt.datetime.now"
            ):
                found.append(ast.unparse(node.func).rsplit(".", 1)[-1])
    return found


@pytest.mark.requirement("SF-10")
def test_no_call_hands_the_app_clock_to_a_visibility_decision(repo_root):
    """c6a00ab moved seven readers onto the database clock and the portal's
    one-click, written later, read the app's again (review T2-C6). A skew test
    per door only covers the doors someone remembered; this covers the ones
    written next."""
    src = repo_root / "packages/aivs-server/src/aivs_server"
    unexplained = sorted(
        f"{path.relative_to(src)}: {callee}"
        for path in src.rglob("*.py")
        for callee in _app_clock_calls(path.read_text())
        if (str(path.relative_to(src)), callee) not in _APP_CLOCK_ALLOWED
    )
    assert unexplained == []


def _lock_clock_functions(source: str) -> set[str]:
    """Functions whose ``now`` defaults to ``None``: they stamp on the clock they
    read under the publication or circle lock, and take ``now`` only from tests."""
    found = set()
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        arguments = node.args
        named = [*zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True)]
        positional_defaults = arguments.args[len(arguments.args) - len(arguments.defaults) :]
        named += zip(positional_defaults, arguments.defaults, strict=True)
        if any(
            arg.arg == "now" and isinstance(default, ast.Constant) and default.value is None
            for arg, default in named
        ):
            found.add(node.name)
    return found


def _calls_passing_now(source: str, callees: set[str]) -> list[str]:
    """Calls in ``source`` to one of ``callees`` that pass ``now=`` at all."""
    return [
        ast.unparse(node.func).rsplit(".", 1)[-1]
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call)
        and ast.unparse(node.func).rsplit(".", 1)[-1] in callees
        and any(keyword.arg == "now" for keyword in node.keywords)
    ]


@pytest.mark.requirement("SF-10")
def test_no_production_call_overrides_the_clock_read_under_the_lock(repo_root):
    """Distribution, early release, the sweeper, revocation and circle rules
    read the database's clock *after* taking their lock, and accept ``now`` for
    tests only. The audit above sees only a literal ``now=dt.datetime.now()``;
    ``stamp = dt.datetime.now(dt.UTC)`` then ``now=stamp`` passed it, and would
    have stamped content on a replica's clock, below cursors already issued.
    Any production value here is wrong, whichever clock it came from: it was
    read before the lock."""
    src = repo_root / "packages/aivs-server/src/aivs_server"
    sources = {path.relative_to(src): path.read_text() for path in src.rglob("*.py")}
    lock_clock = set().union(*(_lock_clock_functions(text) for text in sources.values()))
    overridden = sorted(
        f"{path}: {callee}"
        for path, text in sources.items()
        for callee in _calls_passing_now(text, lock_clock)
    )
    assert lock_clock >= {
        "distribute_submission",
        "release_embargo_now",
        "sweep_due_embargoes",
        "revoke_contribution",
        "reconcile_circle",
    }, "the detector no longer recognises the functions it exists to guard"
    assert overridden == []
