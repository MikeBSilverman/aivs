"""A firm's people: invited, enrolled by themselves, turned off (R21, L-P1)."""

from __future__ import annotations

import asyncio
import datetime as dt
import re
import uuid

import pyotp
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import create_async_engine

from aivs_schemas.enums import OperatorRole, OrgType
from aivs_server.db.models import AuditLog, Operator, Organization, PortalSession
from tests.conftest import TEST_DATABASE_URL, proxy_headers

PASSWORD = "correct horse battery staple"
API = "/api/v1/orgs"


@pytest.fixture
async def firm(client, isac, make_org, make_cert, make_operator, human_headers):
    """A member firm with a recorded mail domain, its org admin and an analyst, signed in."""
    _isac_org, isac_headers = isac
    org = await make_org("people-bank", org_type=OrgType.GSIB)
    recorded = await client.post(
        f"{API}/{org.id}/mail-domains", json={"domain": "people-bank.example"}, headers=isac_headers
    )
    assert recorded.status_code == 201, recorded.text
    pem, _ = await make_cert(org)
    admin, _seed = await make_operator(org, roles=(OperatorRole.ORG_ADMIN,))
    analyst, _seed = await make_operator(org)
    return {
        "org": org,
        "pem": pem,
        "admin": await human_headers(admin, pem),
        "analyst": await human_headers(analyst, pem),
        "analyst_operator": analyst,
        "machine": proxy_headers(pem),
        "isac": isac_headers,
    }


@pytest.fixture
async def peer(make_org, make_cert, make_operator, human_headers):
    org = await make_org("peer-bank", org_type=OrgType.GSIB)
    pem, _ = await make_cert(org)
    admin, _seed = await make_operator(org, roles=(OperatorRole.ORG_ADMIN,))
    return {"org": org, "pem": pem, "admin": await human_headers(admin, pem)}


async def invite(client, firm, headers, **body: object):
    payload = {
        "email": f"{uuid.uuid4().hex[:8]}@people-bank.example",
        "display_name": "New Person",
        "roles": ["analyst"],
        **body,
    }
    return await client.post(f"{API}/{firm['org'].id}/people", json=payload, headers=headers)


async def enrol(client, pem, code, password=PASSWORD):
    form = await client.get("/portal/enrol", headers=proxy_headers(pem))
    assert form.status_code == 200
    token = re.search(r'name="csrf_token" value="([^"]+)"', form.text).group(1)
    return await client.post(
        "/portal/enrol",
        data={"code": code, "password": password, "password_again": password, "csrf_token": token},
        headers=proxy_headers(pem),
    )


async def sign_in(client, email, seed, pem):
    form = await client.get("/portal/login", headers=proxy_headers(pem))
    token = re.search(r'name="csrf_token" value="([^"]+)"', form.text).group(1)
    return await client.post(
        "/portal/login",
        data={
            "email": email,
            "password": PASSWORD,
            "totp_code": pyotp.TOTP(seed).now(),
            "csrf_token": token,
        },
        headers=proxy_headers(pem),
    )


def seed_on(page: str) -> str:
    return re.search(r'<p class="mono">([A-Z2-7]+)</p>', page).group(1)


# ---------------------------------------------------------------------------
# Inviting and enrolling
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-110")
async def test_an_invited_person_sets_their_own_credentials_and_signs_in(client, firm):
    email = "new.analyst@people-bank.example"
    invited = await invite(client, firm, firm["admin"], email=email)
    assert invited.status_code == 201, invited.text
    code = invited.json()["enrolment_code"]

    listed = (await client.get(f"{API}/{firm['org'].id}/people", headers=firm["admin"])).json()
    assert [p["enrolment_pending"] for p in listed if p["email"] == email] == [True]

    enrolled = await enrol(client, firm["pem"], code)
    assert enrolled.status_code == 200, enrolled.text
    signed_in = await sign_in(client, email, seed_on(enrolled.text), firm["pem"])
    assert signed_in.status_code == 303, signed_in.text


@pytest.mark.requirement("SF-110")
async def test_a_member_can_now_have_an_auditor_with_an_end_date(client, firm, session):
    ends = (dt.datetime.now(dt.UTC) + dt.timedelta(days=30)).isoformat()
    without = await invite(client, firm, firm["admin"], roles=["auditor"])
    invited = await invite(client, firm, firm["admin"], roles=["auditor"], role_expires_at=ends)

    assert without.status_code == 409
    assert invited.status_code == 201, invited.text
    person = await session.get(Operator, uuid.UUID(invited.json()["operator_id"]))
    assert person.roles == [OperatorRole.AUDITOR]


@pytest.mark.requirement("SF-110")
async def test_an_invited_person_holds_no_credential_until_they_enrol(client, firm, session):
    invited = await invite(client, firm, firm["admin"])
    person = await session.get(Operator, uuid.UUID(invited.json()["operator_id"]))

    assert (person.password_hash, person.totp_secret_encrypted) == (None, None)
    assert person.enrolment_token_sha256 != invited.json()["enrolment_code"]


@pytest.mark.requirement("SF-110")
async def test_a_code_works_once_and_only_on_its_own_firms_certificate(client, firm, peer):
    code = (await invite(client, firm, firm["admin"])).json()["enrolment_code"]

    elsewhere = await enrol(client, peer["pem"], code)
    unknown = await enrol(client, firm["pem"], "not-a-code")
    first = await enrol(client, firm["pem"], code)
    again = await enrol(client, firm["pem"], code)

    assert first.status_code == 200
    assert elsewhere.status_code == unknown.status_code == again.status_code == 401
    # One refusal for every reason: the page says nothing about which codes exist.
    assert _notice(elsewhere.text) == _notice(unknown.text) == _notice(again.text)


@pytest.mark.requirement("SF-110")
async def test_an_expired_code_is_refused(client, firm, session):
    invited = (await invite(client, firm, firm["admin"])).json()
    person = await session.get(Operator, uuid.UUID(invited["operator_id"]))
    person.enrolment_expires_at = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1)
    await session.commit()

    assert (await enrol(client, firm["pem"], invited["enrolment_code"])).status_code == 401


def _notice(page: str) -> str:
    return re.search(r'notice-error">([^<]+)<', page).group(1)


# ---------------------------------------------------------------------------
# Who may invite, and whom
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-110")
@pytest.mark.parametrize("who", ["analyst", "machine"])
async def test_only_the_firms_admin_or_the_isac_invites(client, firm, who):
    refused = await invite(client, firm, firm[who])
    by_isac = await invite(client, firm, firm["isac"])

    assert refused.status_code == 404
    assert by_isac.status_code == 201, by_isac.text


@pytest.mark.requirement("SF-110")
async def test_a_firms_admin_cannot_reach_another_firms_people(client, firm, peer):
    org_id = firm["org"].id
    invited = await client.post(
        f"{API}/{org_id}/people",
        json={"email": "x@people-bank.example", "display_name": "X", "roles": ["analyst"]},
        headers=peer["admin"],
    )
    listed = await client.get(f"{API}/{org_id}/people", headers=peer["admin"])
    nobody = await client.get(f"{API}/{uuid.uuid4()}/people", headers=peer["admin"])
    person = firm["analyst_operator"].id
    turned_off = await client.post(
        f"{API}/{org_id}/people/{person}/deactivate", headers=peer["admin"]
    )

    assert invited.status_code == listed.status_code == turned_off.status_code == 404
    assert listed.content == nobody.content


@pytest.mark.requirement("SF-110")
async def test_naming_another_firm_never_waits_on_or_takes_its_row_lock(client, firm, peer):
    """A refusal before any lookup: a firm's admin cannot make its requests queue behind,
    or hold, another firm's organisation row (which a quarantine or an offboarding locks)."""
    holder = create_async_engine(TEST_DATABASE_URL)
    try:
        async with holder.connect() as connection, connection.begin():
            await connection.execute(
                select(Organization.id).where(Organization.id == firm["org"].id).with_for_update()
            )
            invited = await asyncio.wait_for(
                client.post(
                    f"{API}/{firm['org'].id}/people",
                    json={
                        "email": "x@people-bank.example",
                        "display_name": "X",
                        "roles": ["analyst"],
                    },
                    headers=peer["admin"],
                ),
                timeout=5,
            )
    finally:
        await holder.dispose()

    assert invited.status_code == 404


@pytest.mark.requirement("SF-110")
async def test_an_invitation_can_name_only_the_firms_own_addresses(client, firm, peer, session):
    """Addresses are unique on the instance, so a refusal for a peer's taken address would
    say it is registered here; held to the firm's own domains, nothing about a peer leaks."""
    peer_person = (
        await session.scalars(select(Operator).where(Operator.org_id == peer["org"].id))
    ).first()
    taken_elsewhere = await invite(client, firm, firm["admin"], email=peer_person.email)
    free_elsewhere = await invite(client, firm, firm["admin"], email="nobody@peer-bank.test")

    assert taken_elsewhere.status_code == free_elsewhere.status_code == 409
    assert taken_elsewhere.json() == free_elsewhere.json()


@pytest.mark.requirement("SF-110")
async def test_no_isac_role_and_no_isac_staff_are_invited(client, firm, isac):
    isac_org, isac_headers = isac
    isac_role = await invite(client, firm, firm["isac"], roles=["isac_editor"])
    into_the_isac = await client.post(
        f"{API}/{isac_org.id}/people",
        json={"email": "x@isac.test", "display_name": "X", "roles": ["analyst"]},
        headers=isac_headers,
    )

    assert isac_role.status_code == 409
    assert "can only be held at the hosting ISAC" in isac_role.json()["title"]
    assert into_the_isac.status_code == 404


# ---------------------------------------------------------------------------
# Turning someone off
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-110")
async def test_deactivating_a_person_ends_their_sessions_and_their_sign_in(client, firm, session):
    person = firm["analyst_operator"]
    turned_off = await client.post(
        f"{API}/{firm['org'].id}/people/{person.id}/deactivate", headers=firm["admin"]
    )
    assert turned_off.status_code == 204

    open_sessions = await session.scalar(
        select(PortalSession.id).where(
            PortalSession.operator_id == person.id, PortalSession.revoked_at.is_(None)
        )
    )
    assert open_sessions is None
    assert (await client.get("/api/v1/whoami", headers=firm["analyst"])).status_code == 401
    row = await session.scalar(
        select(AuditLog).where(
            AuditLog.action == "operator.deactivated", AuditLog.resource_id == str(person.id)
        )
    )
    assert row is not None
    assert row.details == {"sessions_ended": 1}


@pytest.mark.requirement("SF-110")
async def test_the_last_system_admin_is_never_turned_off(
    client, isac_org, make_cert, make_operator, human_headers
):
    pem, _ = await make_cert(isac_org)
    admin, _seed = await make_operator(isac_org, roles=(OperatorRole.SYSTEM_ADMIN,))
    headers = await human_headers(admin, pem)

    refused = await client.post(
        f"{API}/{isac_org.id}/people/{admin.id}/deactivate", headers=headers
    )

    assert refused.status_code == 409
    assert "last active system admin" in refused.json()["title"]


@pytest.mark.requirement("SF-110")
async def test_a_system_admin_turns_off_isac_staff_and_nobody_else_does(
    client, isac_org, make_cert, make_operator, human_headers
):
    pem, _ = await make_cert(isac_org)
    admin, _seed = await make_operator(isac_org, roles=(OperatorRole.SYSTEM_ADMIN,))
    second, _seed = await make_operator(isac_org, roles=(OperatorRole.SYSTEM_ADMIN,))
    editor, _seed = await make_operator(isac_org, roles=(OperatorRole.ISAC_EDITOR,))
    editor_headers = await human_headers(editor, pem)
    admin_headers = await human_headers(admin, pem)

    by_editor = await client.post(
        f"{API}/{isac_org.id}/people/{second.id}/deactivate", headers=editor_headers
    )
    by_admin = await client.post(
        f"{API}/{isac_org.id}/people/{second.id}/deactivate", headers=admin_headers
    )

    assert by_editor.status_code == 404
    assert by_admin.status_code == 204
