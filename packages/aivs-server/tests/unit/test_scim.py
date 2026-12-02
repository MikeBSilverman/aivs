"""The member directory turns people off over SCIM, and does nothing else (Q46, SF-108).

Each test sends what Entra ID or Okta sends, through the application as the
public listener would pass it: no client certificate, the directory's bearer
token in the Authorization header.
"""

from __future__ import annotations

import datetime as dt
import hashlib

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from aivs_schemas.enums import OperatorRole, OrgType
from aivs_server.audit.log import AuditAction
from aivs_server.auth.sessions import (
    SessionRejectedError,
    establish_sso_session,
    resolve_sso_session,
)
from aivs_server.db.models import AuditLog, Operator, PortalSession
from aivs_server.main import create_app
from aivs_server.services.detections import RULES, Rule, run_detections
from aivs_server.services.scim import ScimInvalidError, active_from_patch, token_matches
from tests.sso_support import ISSUER, SCIM_TOKEN, SCIM_TOKEN_SHA256, browser, sso_settings
from tests.unit.test_smtp_settings import _settings

pytestmark = pytest.mark.db

USERS = "/scim/v2/Users"
SCIM = {"authorization": f"Bearer {SCIM_TOKEN}"}
PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


@pytest.fixture
async def scim_app(app, settings):
    """The application with member SSO and SCIM configured."""
    return create_app(sso_settings(settings))


@pytest.fixture
async def client(scim_app):
    async with browser(scim_app) as directory:
        yield directory


@pytest.fixture
async def firm(make_org):
    return await make_org("meridian-global", org_type=OrgType.GSIB)


async def federated(make_operator, org, email: str, *, issuer: str = ISSUER) -> Operator:
    person, _seed = await make_operator(org, roles=(OperatorRole.ANALYST,), email=email)
    person.federated_issuer, person.federated_subject = issuer, f"subject-{email}"
    return person


@pytest.fixture
async def alice(session, make_operator, firm):
    person = await federated(make_operator, firm, "alice@meridian.test")
    await session.commit()
    return person


def deactivate_entra() -> dict:
    return {
        "schemas": [PATCH_OP],
        "Operations": [{"op": "Replace", "path": "active", "value": "False"}],
    }


async def reload(session, person: Operator) -> Operator:
    return await session.get(Operator, person.id, populate_existing=True)


# ---------------------------------------------------------------------------
# Finding people
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-108")
async def test_the_directory_finds_a_linked_person_by_user_name(client, alice):
    found = await client.get(
        USERS, params={"filter": 'userName eq "ALICE@meridian.test"'}, headers=SCIM
    )

    assert found.status_code == 200, found.text
    assert found.headers["content-type"].startswith("application/scim+json")
    body = found.json()
    assert body["totalResults"] == 1
    assert body["Resources"][0] == {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "id": str(alice.id),
        "userName": "alice@meridian.test",
        "active": True,
        "meta": {"resourceType": "User", "location": f"/scim/v2/Users/{alice.id}"},
    }


@pytest.mark.requirement("SF-108")
async def test_the_directory_sees_nobody_the_member_issuer_did_not_link(
    client, session, make_operator, firm, isac_org, alice
):
    """Not a person never linked, not another issuer's, not ISAC staff -- even one whose
    row names the member issuer, which SSO never writes and the hosting ISAC's
    organisation is refused for anyway."""
    local, _seed = await make_operator(
        firm, roles=(OperatorRole.ANALYST,), email="bob@meridian.test"
    )
    other = await federated(make_operator, firm, "carol@meridian.test", issuer="https://other.test")
    staff = await federated(make_operator, isac_org, "s@isac.test")
    await session.commit()

    listed = (await client.get(USERS, headers=SCIM)).json()
    assert [r["id"] for r in listed["Resources"]] == [str(alice.id)]
    for person in (local, other, staff):
        assert (await client.get(f"{USERS}/{person.id}", headers=SCIM)).status_code == 404
        refused = await client.patch(f"{USERS}/{person.id}", json=deactivate_entra(), headers=SCIM)
        assert refused.status_code == 404
        assert (await reload(session, person)).is_active


async def test_no_match_is_an_empty_list_which_is_how_a_connection_is_tested(client):
    probe = await client.get(USERS, params={"filter": 'userName eq "nobody@x.test"'}, headers=SCIM)
    assert probe.status_code == 200
    assert probe.json()["totalResults"] == 0


async def test_only_the_user_name_filter_is_served(client):
    refused = await client.get(USERS, params={"filter": 'emails co "x"'}, headers=SCIM)
    assert refused.status_code == 400
    assert refused.json()["scimType"] == "invalidFilter"


# ---------------------------------------------------------------------------
# The door
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-108")
@pytest.mark.parametrize(
    "authorization",
    [None, "Bearer wrong-token", f"Basic {SCIM_TOKEN}", f"Bearer {SCIM_TOKEN_SHA256}"],
)
async def test_nothing_but_the_directorys_token_opens_it(client, session, alice, authorization):
    """The digest itself is no token: the instance holds nothing that works."""
    headers = {} if authorization is None else {"authorization": authorization}

    refused = await client.patch(f"{USERS}/{alice.id}", json=deactivate_entra(), headers=headers)

    assert refused.status_code == 401
    assert refused.json()["schemas"] == ["urn:ietf:params:scim:api:messages:2.0:Error"]
    assert (await reload(session, alice)).is_active
    row = await session.scalar(
        select(AuditLog)
        .where(AuditLog.action == AuditAction.AUTH_FAILURE)
        .order_by(AuditLog.id.desc())
    )
    assert row is not None
    assert row.details == {"reason": "scim_token"}


@pytest.mark.requirement("SF-108")
async def test_the_previous_token_works_during_a_rotation(app, settings, alice):
    rotated = sso_settings(settings).model_copy(
        update={
            "scim_token_sha256": hashlib.sha256(b"the-new-token").hexdigest(),
            "scim_token_sha256_previous": SCIM_TOKEN_SHA256,
        }
    )
    async with browser(create_app(rotated)) as directory:
        for token in ("the-new-token", SCIM_TOKEN):
            found = await directory.get(
                f"{USERS}/{alice.id}", headers={"authorization": f"Bearer {token}"}
            )
            assert found.status_code == 200


@pytest.mark.requirement("SF-108")
@pytest.mark.parametrize("unset", ["scim_token_sha256", "oidc_member_issuer"])
async def test_unconfigured_no_token_opens_it(app, settings, alice, unset):
    """A 401 like any machine route's, so the answer does not say SCIM is off."""
    async with browser(
        create_app(sso_settings(settings).model_copy(update={unset: None}))
    ) as directory:
        assert (await directory.get(USERS, headers=SCIM)).status_code == 401


def test_the_token_comparison_takes_the_digest_not_the_token():
    assert token_matches(SCIM_TOKEN, [None, SCIM_TOKEN_SHA256])
    assert not token_matches(SCIM_TOKEN_SHA256, [SCIM_TOKEN_SHA256])
    assert not token_matches(SCIM_TOKEN, [None, None])


# ---------------------------------------------------------------------------
# Turning off
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-108")
@pytest.mark.parametrize(
    ("method", "body"),
    [
        ("PATCH", deactivate_entra()),
        (
            "PATCH",
            {"schemas": [PATCH_OP], "Operations": [{"op": "replace", "value": {"active": False}}]},
        ),
        ("PUT", {"userName": "alice@meridian.test", "active": False}),
        ("DELETE", None),
    ],
    ids=["entra", "okta-patch", "okta-put", "delete"],
)
async def test_each_directorys_deactivation_turns_the_person_off(
    client, session, alice, method, body
):
    response = await client.request(method, f"{USERS}/{alice.id}", json=body, headers=SCIM)

    assert response.status_code in {200, 204}, response.text
    person = await reload(session, alice)
    assert not person.is_active
    assert person.directory_deactivated_at is not None
    assert await session.get(Operator, alice.id) is not None, "a row is evidence: never deleted"


@pytest.mark.requirement("SF-108")
async def test_turning_off_ends_the_live_session_at_once_and_is_audited(
    client, session, settings, alice
):
    configured = sso_settings(settings)
    now = dt.datetime.now(dt.UTC)
    established = await establish_sso_session(
        session,
        configured,
        operator=alice,
        issuer=ISSUER,
        subject=alice.federated_subject,
        device_cookie="device",
        amr=("pwd", "mfa"),
        source_ip=None,
        user_agent=None,
        now=now,
    )
    await session.commit()

    await client.patch(f"{USERS}/{alice.id}", json=deactivate_entra(), headers=SCIM)

    row = await session.scalar(
        select(PortalSession)
        .where(PortalSession.operator_id == alice.id)
        .execution_options(populate_existing=True)
    )
    assert row.revoked_at is not None
    with pytest.raises(SessionRejectedError):
        await resolve_sso_session(
            session,
            configured,
            token=established.token,
            device_cookie="device",
            request_id="scim-test",
            source_ip=None,
            now=now,
        )
    audited = await session.scalar(
        select(AuditLog).where(AuditLog.action == AuditAction.OPERATOR_DIRECTORY_DEACTIVATED)
    )
    assert audited.resource_id == str(alice.id)
    assert (audited.actor_type, audited.actor_id) == ("system", "scim")
    assert audited.details == {"sessions_ended": 1}


async def test_a_repeated_deactivation_changes_and_records_nothing(client, session, alice):
    for _ in range(2):
        await client.patch(f"{USERS}/{alice.id}", json=deactivate_entra(), headers=SCIM)
    rows = await session.scalars(
        select(AuditLog).where(AuditLog.action == AuditAction.OPERATOR_DIRECTORY_DEACTIVATED)
    )
    assert len(rows.all()) == 1


# ---------------------------------------------------------------------------
# What it may not do
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-108")
async def test_the_directory_creates_nobody(client, session):
    refused = await client.post(
        USERS, json={"userName": "new@meridian.test", "active": True}, headers=SCIM
    )
    assert refused.status_code == 403
    assert (
        await session.scalar(select(Operator).where(Operator.email == "new@meridian.test")) is None
    )


@pytest.mark.requirement("SF-108")
async def test_the_directory_changes_nothing_but_active(client, session, alice):
    changed = await client.patch(
        f"{USERS}/{alice.id}",
        json={
            "schemas": [PATCH_OP],
            "Operations": [
                {"op": "Replace", "path": "userName", "value": "mallory@meridian.test"},
                {"op": "Replace", "path": "roles", "value": [{"value": "org_admin"}]},
                {"op": "replace", "value": {"displayName": "Mallory"}},
            ],
        },
        headers=SCIM,
    )
    assert changed.status_code == 200
    person = await reload(session, alice)
    assert (person.email, person.roles, person.is_active) == (
        "alice@meridian.test",
        [OperatorRole.ANALYST],
        True,
    )


@pytest.mark.requirement("SF-108")
async def test_the_directory_turns_back_on_only_whom_it_turned_off(client, session, alice):
    reactivate = {
        "schemas": [PATCH_OP],
        "Operations": [{"op": "Replace", "path": "active", "value": "True"}],
    }
    await client.patch(f"{USERS}/{alice.id}", json=deactivate_entra(), headers=SCIM)

    back = await client.patch(f"{USERS}/{alice.id}", json=reactivate, headers=SCIM)
    assert back.status_code == 200
    assert (await reload(session, alice)).is_active

    person = await reload(session, alice)
    person.is_active = False  # off for AIVS's own reasons, not the directory's
    await session.commit()
    refused = await client.patch(f"{USERS}/{alice.id}", json=reactivate, headers=SCIM)
    assert refused.status_code == 403
    assert "not by the directory" in refused.json()["detail"]
    assert not (await reload(session, alice)).is_active


def patch(*operations: object) -> dict:
    return {"schemas": [PATCH_OP], "Operations": list(operations)}


@pytest.mark.requirement("SF-108")
@pytest.mark.parametrize(
    ("body", "wanted"),
    [
        (patch({"op": "Replace", "path": "active", "value": "False"}), False),
        (patch({"op": "replace", "path": "active", "value": True}), True),
        (patch({"op": "replace", "value": {"active": False, "displayName": "x"}}), False),
        # RFC 7643 §2.1: attribute names are case-insensitive, and a path may
        # carry the User schema's URN. Either unrecognised would answer 200
        # and leave the person on.
        (patch({"op": "replace", "value": {"Active": False}}), False),
        (patch({"op": "replace", "path": "ACTIVE", "value": "false"}), False),
        (
            patch(
                {
                    "op": "replace",
                    "path": "urn:ietf:params:scim:schemas:core:2.0:User:active",
                    "value": False,
                }
            ),
            False,
        ),
        (patch({"op": "remove", "path": "active"}), None),
        (patch({"op": "replace", "path": "displayName", "value": "x"}), None),
    ],
    ids=[
        "entra",
        "okta-path",
        "okta-value",
        "capitalised-value",
        "capitalised-path",
        "urn-path",
        "remove-ignored",
        "other-attribute",
    ],
)
def test_the_patch_is_read_for_active_alone(body, wanted):
    assert active_from_patch(body) is wanted


@pytest.mark.parametrize(
    "body",
    [
        patch("x"),
        {"schemas": PATCH_OP, "Operations": []},
        {"schemas": [PATCH_OP], "Operations": {"op": "replace"}},
        patch({"op": "replace", "value": "not an object"}),
        patch({"op": "replace", "path": 7, "value": False}),
        ["not", "an", "object"],
    ],
    ids=[
        "operation-not-object",
        "schemas-not-list",
        "operations-not-list",
        "value-not-object",
        "path-not-string",
        "body-not-object",
    ],
)
def test_a_malformed_patch_is_invalid_not_a_server_fault(body):
    with pytest.raises(ScimInvalidError):
        active_from_patch(body)


async def test_a_malformed_patch_is_a_400_over_the_wire(client, session, alice):
    for body in (patch("x"), {"schemas": PATCH_OP, "Operations": []}):
        refused = await client.patch(f"{USERS}/{alice.id}", json=body, headers=SCIM)
        assert refused.status_code == 400, refused.text
        assert refused.json()["scimType"] == "invalidSyntax"
    assert (await reload(session, alice)).is_active


@pytest.mark.requirement("SF-108")
async def test_a_linked_person_with_a_password_too_is_turned_off(
    client, session, make_operator, firm
):
    """Linked is the test, whatever else the person holds: leaving the directory
    means leaving the firm, and a certificate and password do not change that."""
    both = await federated(make_operator, firm, "dana@meridian.test")
    await session.commit()
    assert (await reload(session, both)).password_hash is not None

    turned_off = await client.delete(f"{USERS}/{both.id}", headers=SCIM)

    assert turned_off.status_code == 204
    assert not (await reload(session, both)).is_active


async def test_a_very_large_start_index_is_refused_not_a_server_fault(client):
    refused = await client.get(USERS, params={"startIndex": 2**40}, headers=SCIM)
    assert refused.status_code in {400, 422}


@pytest.mark.requirement("SF-108")
@pytest.mark.parametrize(
    ("overrides", "named"),
    [
        ({"scim_token_sha256_previous": SCIM_TOKEN_SHA256}, "scim_token_sha256_previous"),
        (
            {
                "scim_token_sha256": SCIM_TOKEN_SHA256,
                "scim_token_sha256_previous": SCIM_TOKEN_SHA256,
            },
            "equal to the current",
        ),
        ({"scim_token_sha256": hashlib.sha256(b"").hexdigest()}, "empty token"),
    ],
    ids=["previous-alone", "equal", "empty-token"],
)
def test_a_digest_that_cannot_be_meant_stops_the_instance(overrides, named):
    sso = {
        "oidc_member_issuer": ISSUER,
        "oidc_member_client_id": "c",
        "oidc_member_redirect_uri": "https://members.aivs.test/portal/sso/callback",
    }
    with pytest.raises(ValidationError, match=named):
        _settings(**sso, **overrides)


async def test_an_active_that_is_not_a_boolean_is_refused(client, session, alice):
    refused = await client.patch(
        f"{USERS}/{alice.id}",
        json={
            "schemas": [PATCH_OP],
            "Operations": [{"op": "replace", "path": "active", "value": "no"}],
        },
        headers=SCIM,
    )
    assert refused.status_code == 400
    assert (await reload(session, alice)).is_active


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-108")
def test_outside_dev_scim_needs_the_member_issuer():
    with pytest.raises(ValidationError, match="scim_token_sha256"):
        _settings(scim_token_sha256=SCIM_TOKEN_SHA256)


def test_a_digest_is_64_hex_characters_and_empty_means_unset():
    with pytest.raises(ValidationError, match="scim_token_sha256"):
        _settings(scim_token_sha256=SCIM_TOKEN)
    assert _settings(scim_token_sha256="").scim_token_sha256 is None


@pytest.mark.requirement("SF-108")
async def test_many_turned_off_at_once_raises_an_alert_from_the_real_rows(
    client, session, make_operator, firm
):
    people = [await federated(make_operator, firm, f"p{n}@meridian.test") for n in range(3)]
    await session.commit()
    for person in people:
        await client.delete(f"{USERS}/{person.id}", headers=SCIM)

    rule = next(rule for rule in RULES if rule.name == "directory_deactivation_burst")
    found = await run_detections(
        session,
        quarantine_policy="propose",
        now=dt.datetime.now(dt.UTC),
        rules=[Rule(rule.name, rule.severity, rule.window, 3, rule.check)],
    )

    assert [(finding.rule, finding.count) for finding in found] == [
        ("directory_deactivation_burst", 3)
    ]
