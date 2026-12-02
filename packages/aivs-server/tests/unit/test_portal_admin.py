"""The hosting ISAC's administrative screens.

These exist because "administer it over the REST API" is a reasonable thing to
say about a library and an unreasonable thing to say about a product an
organisation is meant to operate. The tests care about two things: that the
screens do the same thing the API does, and that they are not a softer door to
it.
"""

from __future__ import annotations

import datetime as dt
import re
import uuid

import pyotp
import pytest
from sqlalchemy import select

from aivs_schemas.enums import CircleRole, OperatorRole, OrgStatus, OrgType
from aivs_server.auth.passwords import hash_password
from aivs_server.auth.secretbox import SecretPurpose
from aivs_server.db.models import (
    Circle,
    CircleMembership,
    MailDomainChange,
    Operator,
    Organization,
    TaxiiCollection,
)
from aivs_server.services.mail_domain_changes import record_domain_plan
from tests.conftest import proxy_headers

pytestmark = pytest.mark.db

ADMIN = "/portal/admin"
PASSWORD = "correct-horse-battery-staple"


@pytest.fixture
async def signed_in_admin(client, make_org, make_cert, session, secret_box):
    """An operator at the hosting ISAC, signed in to the portal."""
    org = await make_org("hosting-isac", org_type=OrgType.ADMIN)
    pem, _ = await make_cert(org)
    secret = pyotp.random_base32()
    # Explicit id: the seal is bound to it, before the column default applies.
    operator_id = uuid.uuid4()
    operator = Operator(
        id=operator_id,
        org_id=org.id,
        email="isac-admin@example.test",
        display_name="ISAC Admin",
        roles=[OperatorRole.ISAC_EDITOR, OperatorRole.ISAC_MEMBERSHIP],
        password_hash=hash_password(PASSWORD),
        totp_secret_encrypted=secret_box.seal(
            secret, purpose=SecretPurpose.TOTP, subject=operator_id
        ),
    )
    session.add(operator)
    await session.commit()

    await sign_in(client, operator, secret, pem)
    return org, pem


async def sign_in(client, operator, secret, pem) -> None:
    """Complete the sign-in flow, leaving the session cookies on the client.

    The login form's token comes from the rendered page; the cookie holds only
    its digest, which is the point of the double-submit pair.
    """
    form = await client.get("/portal/login", headers=proxy_headers(pem))
    assert form.status_code == 200
    token = re.search(r'name="csrf_token" value="([^"]+)"', form.text).group(1)

    response = await client.post(
        "/portal/login",
        data={
            "email": operator.email,
            "password": PASSWORD,
            "totp_code": pyotp.TOTP(secret).now(),
            "csrf_token": token,
        },
        headers=proxy_headers(pem),
    )
    assert response.status_code == 303, response.text


def csrf(client) -> str:
    """The session CSRF token, which the portal sets as a readable cookie."""
    return client.cookies.get("aivs_csrf", "")


# ---------------------------------------------------------------------------
# The screens are the ISAC's alone
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "path",
    [f"{ADMIN}/orgs", f"{ADMIN}/circles"],
)
async def test_the_screens_redirect_an_anonymous_browser_to_sign_in(client, path):
    """The portal refuses differently from the API: a 401 in a browser is a dead end."""
    response = await client.get(path)
    assert response.status_code == 303
    assert response.headers["location"] == "/portal/login"


async def test_a_member_analyst_cannot_reach_the_screens(
    client, make_org, make_cert, session, secret_box
):
    """Same policy predicate as the API, checked before anything happens."""
    org = await make_org("meridian-global", org_type=OrgType.GSIB)
    pem, _ = await make_cert(org)
    secret = pyotp.random_base32()
    # Explicit id: the seal is bound to it, before the column default applies.
    operator_id = uuid.uuid4()
    operator = Operator(
        id=operator_id,
        org_id=org.id,
        email="analyst@example.test",
        display_name="Analyst",
        roles=[OperatorRole.ANALYST],
        password_hash=hash_password(PASSWORD),
        totp_secret_encrypted=secret_box.seal(
            secret, purpose=SecretPurpose.TOTP, subject=operator_id
        ),
    )
    session.add(operator)
    await session.commit()

    await sign_in(client, operator, secret, pem)

    refused = await client.get(f"{ADMIN}/orgs", headers=proxy_headers(pem))
    assert refused.status_code == 403


# ---------------------------------------------------------------------------
# Organisations
# ---------------------------------------------------------------------------
async def test_an_operator_can_enrol_and_activate_an_organisation(client, signed_in_admin, session):
    """Enrolment and activation stay two steps, exactly as over the API."""
    _org, pem = signed_in_admin

    enrolled = await client.post(
        f"{ADMIN}/orgs",
        data={
            "csrf_token": csrf(client),
            "slug": "atlantic-clearing",
            "name": "Atlantic Clearing",
            "org_type": "section9",
        },
        headers=proxy_headers(pem),
    )
    assert enrolled.status_code == 303, enrolled.text

    created = (
        await session.execute(select(Organization).where(Organization.slug == "atlantic-clearing"))
    ).scalar_one()
    assert created.status is OrgStatus.PENDING, "enrolment alone is not access"

    activated = await client.post(
        f"{ADMIN}/orgs/{created.id}/activate",
        data={"csrf_token": csrf(client)},
        headers=proxy_headers(pem),
    )
    assert activated.status_code == 303
    await session.refresh(created)
    assert created.status is OrgStatus.ACTIVE


async def test_a_refused_enrolment_says_why_without_the_databases_words(
    client, signed_in_admin, make_org
):
    """A taken slug is named as such; the raw IntegrityError (SQL, constraint
    names, parameters) never reaches the screen. The pair is a fresh slug."""
    _org, pem = signed_in_admin
    await make_org("atlantic-clearing", org_type=OrgType.SECTION9)

    async def enrol(slug: str) -> str:
        await client.post(
            f"{ADMIN}/orgs",
            data={
                "csrf_token": csrf(client),
                "slug": slug,
                "name": "Atlantic Clearing",
                "org_type": "section9",
            },
            headers=proxy_headers(pem),
        )
        return (await client.get(f"{ADMIN}/orgs", headers=proxy_headers(pem))).text

    taken = await enrol("atlantic-clearing")
    fresh = await enrol("pacific-clearing")

    assert "already exists" in taken
    for leak in ("IntegrityError", "duplicate key", "INSERT INTO", "organizations_slug"):
        assert leak not in taken
    assert "Enrolled pacific-clearing" in fresh


async def test_enrolling_without_a_csrf_token_is_refused(client, signed_in_admin):
    _org, pem = signed_in_admin
    response = await client.post(
        f"{ADMIN}/orgs",
        data={
            "csrf_token": "forged",
            "slug": "rogue-firm",
            "name": "Rogue",
            "org_type": "gsib",
        },
        headers=proxy_headers(pem),
    )
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# Circles
# ---------------------------------------------------------------------------
async def test_an_operator_can_create_a_circle_with_a_rule(client, signed_in_admin, session):
    """The rule populates the circle on creation, as it does over the API."""
    _org, pem = signed_in_admin

    existing = Organization(
        slug="a-section9-firm",
        name="A Section 9 Firm",
        org_type=OrgType.SECTION9,
        status=OrgStatus.ACTIVE,
        stix_identity_id=f"identity--{uuid.uuid4()}",
    )
    session.add(existing)
    await session.commit()

    created = await client.post(
        f"{ADMIN}/circles",
        data={
            "csrf_token": csrf(client),
            "slug": "section9",
            "name": "Section 9",
            "minimum_tlp": "amber",
            "auto_member_org_types": ["section9"],
        },
        headers=proxy_headers(pem),
    )
    assert created.status_code == 303, created.text

    circle = (await session.execute(select(Circle).where(Circle.slug == "section9"))).scalar_one()
    assert circle.auto_member_org_types == ["section9"]

    members = (
        (
            await session.execute(
                select(CircleMembership).where(CircleMembership.circle_id == circle.id)
            )
        )
        .scalars()
        .all()
    )
    assert [row.org_id for row in members] == [existing.id]
    assert members[0].managed_by_rule is True


async def test_a_pasted_roster_adds_members(client, signed_in_admin, make_circle, session):
    """Slugs, one per line -- the form an operator already has the list in."""
    _org, pem = signed_in_admin
    circle = await make_circle("gsib")
    for slug in ("firm-one", "firm-two"):
        session.add(
            Organization(
                slug=slug,
                name=slug.title(),
                org_type=OrgType.GSIB,
                status=OrgStatus.ACTIVE,
                stix_identity_id=f"identity--{uuid.uuid4()}",
            )
        )
    await session.commit()

    added = await client.post(
        f"{ADMIN}/circles/{circle.id}/members",
        data={
            "csrf_token": csrf(client),
            "roster": "firm-one\nfirm-two",
            "role": "member",
        },
        headers=proxy_headers(pem),
    )
    assert added.status_code == 303, added.text

    members = (
        (
            await session.execute(
                select(CircleMembership).where(CircleMembership.circle_id == circle.id)
            )
        )
        .scalars()
        .all()
    )
    assert len(members) == 2


async def test_a_roster_with_no_role_gives_each_organisation_its_types_default(
    client, signed_in_admin, make_circle, session
):
    """A bank contributes where it reads; a vendor reads unless named a contributor."""
    _org, pem = signed_in_admin
    circle = await make_circle("coordination")
    for slug, org_type in (("meridian-global", OrgType.GSIB), ("acme-software", OrgType.VENDOR)):
        session.add(
            Organization(
                slug=slug,
                name=slug.title(),
                org_type=org_type,
                status=OrgStatus.ACTIVE,
                stix_identity_id=f"identity--{uuid.uuid4()}",
            )
        )
    await session.commit()

    added = await client.post(
        f"{ADMIN}/circles/{circle.id}/members",
        data={"csrf_token": csrf(client), "roster": "meridian-global\nacme-software", "role": ""},
        headers=proxy_headers(pem),
    )

    assert added.status_code == 303, added.text
    rows = await session.execute(
        select(Organization.slug, CircleMembership.role)
        .join(CircleMembership, CircleMembership.org_id == Organization.id)
        .where(CircleMembership.circle_id == circle.id)
    )
    assert dict(rows.all()) == {
        "meridian-global": CircleRole.CONTRIBUTOR,
        "acme-software": CircleRole.MEMBER,
    }


async def test_an_unknown_slug_in_a_roster_adds_nobody(
    client, signed_in_admin, make_circle, session
):
    """All or nothing, so an operator is never told a group is complete when it is not."""
    _org, pem = signed_in_admin
    circle = await make_circle("gsib")
    session.add(
        Organization(
            slug="firm-one",
            name="Firm One",
            org_type=OrgType.GSIB,
            status=OrgStatus.ACTIVE,
            stix_identity_id=f"identity--{uuid.uuid4()}",
        )
    )
    await session.commit()

    response = await client.post(
        f"{ADMIN}/circles/{circle.id}/members",
        data={
            "csrf_token": csrf(client),
            "roster": "firm-one, no-such-firm",
            "role": "member",
        },
        headers=proxy_headers(pem),
    )
    assert response.status_code == 303, "the operator is redirected with a notice"

    members = (
        (
            await session.execute(
                select(CircleMembership).where(CircleMembership.circle_id == circle.id)
            )
        )
        .scalars()
        .all()
    )
    assert members == [], "a partial roster must not be partially applied"


async def test_the_circle_screen_shows_membership_start(
    client, signed_in_admin, make_circle, make_org, join_circle
):
    """Join date is on the page because it bounds what the member can read.

    An operator answering "why can they not see this?" needs it in front of
    them, not in a database.
    """
    _org, pem = signed_in_admin
    circle = await make_circle("section9")
    member = await make_org("meridian-global", org_type=OrgType.GSIB)
    await join_circle(member, circle)

    page = await client.get(f"{ADMIN}/circles/{circle.id}", headers=proxy_headers(pem))
    assert page.status_code == 200
    assert "meridian-global" in page.text
    assert "Member since" in page.text


async def test_the_portal_refuses_a_rule_naming_an_ineligible_type(
    client, signed_in_admin, session
):
    """The portal took raw form strings straight into the column, including the
    ISAC's own ``admin`` type. It now uses the API's request model; a sector
    type in the same form is the control."""
    _org, pem = signed_in_admin
    for slug, org_type in (("everyone", "admin"), ("section9", "section9")):
        await client.post(
            "/portal/admin/circles",
            data={
                "csrf_token": csrf(client),
                "slug": slug,
                "name": slug.title(),
                "minimum_tlp": "amber",
                "auto_member_org_types": [org_type],
            },
            headers=proxy_headers(pem),
        )

    slugs = set((await session.execute(select(Circle.slug))).scalars().all())
    assert "everyone" not in slugs
    assert "section9" in slugs


# ---------------------------------------------------------------------------
# The TAXII inbox switch (Mike, Q19)
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-69")
async def test_an_editor_opens_a_circles_inbox_from_its_page(client, signed_in_admin, session):
    """The screen goes through the API's one writer, so it is no softer door:
    the circle starts closed, the button opens it, and the page says so."""
    _org, pem = signed_in_admin
    made = await client.post(
        f"{ADMIN}/circles",
        data={"csrf_token": csrf(client), "slug": "inbox", "name": "Inbox", "minimum_tlp": "amber"},
        headers=proxy_headers(pem),
    )
    assert made.status_code == 303, made.text
    circle_id = await session.scalar(select(Circle.id).where(Circle.slug == "inbox"))
    before = await client.get(f"{ADMIN}/circles/{circle_id}", headers=proxy_headers(pem))

    opened = await client.post(
        f"{ADMIN}/circles/{circle_id}/taxii-inbox",
        data={"csrf_token": csrf(client), "enabled": "on"},
        headers=proxy_headers(pem),
    )
    after = await client.get(f"{ADMIN}/circles/{circle_id}", headers=proxy_headers(pem))
    can_write = await session.scalar(
        select(TaxiiCollection.can_write).where(TaxiiCollection.circle_id == circle_id)
    )

    assert "<strong>Closed.</strong>" in before.text
    assert opened.status_code == 303, opened.text
    assert "<strong>Open.</strong>" in after.text
    assert can_write is True


async def test_the_inbox_switch_screen_refuses_a_value_that_is_not_on_or_off(
    client, signed_in_admin, session, make_circle, make_collection
):
    _org, pem = signed_in_admin
    circle = await make_circle("inbox-bad")
    await make_collection(circle, can_write=False)
    response = await client.post(
        f"{ADMIN}/circles/{circle.id}/taxii-inbox",
        data={"csrf_token": csrf(client), "enabled": "yes"},
        headers=proxy_headers(pem),
    )
    assert response.status_code == 400


# ---------------------------------------------------------------------------
# Mail-domain changes from Salesforce (Q44)
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-105")
async def test_staff_link_an_account_and_decide_changes_from_the_organisations_page(
    client, signed_in_admin, session, make_org
):
    _org, pem = signed_in_admin
    bank = await make_org("bank", org_type=OrgType.GSIB)
    linked = await client.post(
        f"{ADMIN}/orgs/{bank.id}/salesforce-account",
        data={"csrf_token": csrf(client), "salesforce_account_id": "001A000001AbCdEFGH"},
        headers=proxy_headers(pem),
    )
    assert linked.status_code == 303
    await session.refresh(bank)
    assert bank.salesforce_account_id == "001A000001AbCdEFGH"

    await record_domain_plan(
        session,
        claimed_by_account={"001A000001AbCdEFGH": frozenset({"bank.example", "wrong.example"})},
        now=dt.datetime.now(dt.UTC),
    )
    await session.commit()
    page = await client.get(f"{ADMIN}/orgs", headers=proxy_headers(pem))
    assert "Mail-domain changes from Salesforce" in page.text
    assert "wrong.example" in page.text

    changes = {
        row.domain: row.id for row in (await session.scalars(select(MailDomainChange))).all()
    }
    for domain, decision in (("bank.example", "approve"), ("wrong.example", "reject")):
        decided = await client.post(
            f"{ADMIN}/mail-domain-changes/{changes[domain]}/{decision}",
            data={"csrf_token": csrf(client)},
            headers=proxy_headers(pem),
        )
        assert decided.status_code == 303

    statuses = {
        row.domain: row.status.value
        for row in (
            await session.scalars(
                select(MailDomainChange).execution_options(populate_existing=True)
            )
        ).all()
    }
    assert statuses == {"bank.example": "approved", "wrong.example": "rejected"}
    page = await client.get(f"{ADMIN}/orgs", headers=proxy_headers(pem))
    assert "Mail-domain changes from Salesforce" not in page.text, "nothing left to decide"


async def test_the_portal_refuses_a_short_account_id_and_an_unknown_decision(
    client, signed_in_admin, session, make_org
):
    _org, pem = signed_in_admin
    bank = await make_org("bank", org_type=OrgType.GSIB)

    short = await client.post(
        f"{ADMIN}/orgs/{bank.id}/salesforce-account",
        data={"csrf_token": csrf(client), "salesforce_account_id": "001A000001AbCdE"},
        headers=proxy_headers(pem),
    )
    unknown = await client.post(
        f"{ADMIN}/mail-domain-changes/{uuid.uuid4()}/ratify",
        data={"csrf_token": csrf(client)},
        headers=proxy_headers(pem),
    )

    assert short.status_code == 303
    await session.refresh(bank)
    assert bank.salesforce_account_id is None
    assert unknown.status_code == 404
