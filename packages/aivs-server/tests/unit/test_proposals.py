"""Proposals: another firm suggests values; only the object's owner decides (SF-103).

A vendor that knows "fixed in 4.2.1" for a member's advisory files a proposal
against the object it was sent. Its proposer, the object's owner and ISAC
reviewers read it; nobody else learns it exists. It never reaches members:
it stores no object and never leaves draft. The owner accepts by filing its
own next version, which records the proposal in provenance 1.1 and names the
proposer only when it asked for credit.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from typing import Any

import pytest
from sqlalchemy import func, select

from aivs_schemas.enums import OrgType, ProposalOutcome, SubmissionKind, SubmissionState
from aivs_schemas.extension.builders import (
    AIVS_INTEL_EXTENSION_ID,
    AIVS_PROVENANCE_1_1_EXTENSION_ID,
    AIVS_PROVENANCE_EXTENSION_ID,
)
from aivs_server.audit.log import AuditAction
from aivs_server.db.models import AuditLog, StixObject, Submission, SubmissionProposal
from aivs_server.services.submissions import (
    ACCEPTED_PROPOSAL_IS_FIXED,
    PROPOSALS_HAVE_THEIR_OWN_VERBS,
)
from tests.conftest import is_blocked, proxy_headers
from tests.unit.contribution_world import (
    API,
    LATER,
    STAMP,
    distribute,
    file,
    submit_and_validate,
)
from tests.unit.test_provenance_gate import workaround

pytestmark = pytest.mark.db

PROPOSALS = "/api/v1/proposals"
FIXED = "affected_products/0/fixed_versions"


@pytest.fixture
async def world(make_org, make_cert, make_circle, join_circle, isac):
    circle = await make_circle("proposals-circle")
    firms = {}
    for name, org_type in (
        ("owner", OrgType.GSIB),
        ("vendor", OrgType.VENDOR),
        ("third", OrgType.GSIB),
        ("robot", OrgType.AUTOMATION),
    ):
        org = await make_org(f"proposals-{name}", org_type=org_type)
        pem, _ = await make_cert(org)
        await join_circle(org, circle)
        firms[name] = {"org": org, "pem": pem, "headers": proxy_headers(pem)}
    _isac_org, editor = isac
    return {"circle": circle, "editor": editor, **firms}


def advisory(stix_id: str, *, modified: str = STAMP) -> dict[str, Any]:
    return {
        "type": "vulnerability",
        "spec_version": "2.1",
        "id": stix_id,
        "created": STAMP,
        "modified": modified,
        "name": "Gateway agent bypass",
        "extensions": {
            AIVS_INTEL_EXTENSION_ID: {
                "extension_type": "property-extension",
                "aivs_schema_version": "2.0",
                "discovery_scope": "own_product",
                "cve_status": "pre-cve",
                "affected_products": [
                    {"vendor": "Acme", "product": "Gateway", "version_range": "vers:semver/<4.2.1"}
                ],
            },
            AIVS_PROVENANCE_EXTENSION_ID: {
                "extension_type": "property-extension",
                "generated_by": "our triage desk",
            },
        },
    }


async def publish(client, world, objects: list[dict[str, Any]]) -> str:
    """The owner files, the ISAC validates and distributes; returns the submission id."""
    filed = await file(client, world["owner"]["pem"], objects)
    assert filed.status_code == 201, filed.text
    submission_id = filed.json()["id"]
    validated = await submit_and_validate(
        client, world["owner"]["pem"], submission_id, world["editor"]
    )
    assert validated.status_code == 200, validated.text
    published = await distribute(client, submission_id, world["editor"], world["circle"])
    assert published.status_code == 200, published.text
    return submission_id


async def published_advisory(client, world) -> str:
    stix_id = f"vulnerability--{uuid.uuid4()}"
    await publish(client, world, [advisory(stix_id)])
    return stix_id


async def propose(client, headers, target: str, changes: dict[str, Any], *, credit=False):
    return await client.post(
        PROPOSALS, json={"target": target, "changes": changes, "credit": credit}, headers=headers
    )


async def proposed(client, world, target: str, changes=None, *, by="vendor", credit=False) -> str:
    filed = await propose(
        client, world[by]["headers"], target, changes or {FIXED: ["4.2.1"]}, credit=credit
    )
    assert filed.status_code == 201, filed.text
    return str(filed.json()["id"])


async def stored(session, submission_id: str) -> dict[str, Any]:
    raw = await session.scalar(
        select(StixObject.raw).where(StixObject.submission_id == uuid.UUID(submission_id))
    )
    assert raw is not None
    return dict(raw)


async def _denials(session) -> list[str]:
    rows = await session.scalars(
        select(AuditLog).where(AuditLog.action == AuditAction.ACCESS_DENIED)
    )
    return [str(row.details["reason"]) for row in rows]


# ---------------------------------------------------------------------------
# Filing
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-103")
async def test_a_firm_proposes_a_value_for_an_object_it_was_sent(client, world):
    target = await published_advisory(client, world)

    proposal_id = await proposed(client, world, target)

    seen = await client.get(f"{PROPOSALS}/{proposal_id}", headers=world["vendor"]["headers"])
    assert seen.status_code == 200, seen.text
    assert (seen.json()["target_stix_id"], seen.json()["changes"]) == (target, {FIXED: ["4.2.1"]})
    assert (seen.json()["outcome"], seen.json()["decides"]) == ("open", False)


@pytest.mark.requirement("SF-103")
@pytest.mark.parametrize(
    "path",
    [
        "cvss_v4_base_score",
        "created_by_ref",
        "discovery_scope",
        "cve_status",
        "affected_products/1/fixed_versions",
        "affected_products/0/vendor",
    ],
)
async def test_a_path_off_the_allow_list_is_refused(client, world, path):
    target = await published_advisory(client, world)

    refused = await propose(client, world["vendor"]["headers"], target, {path: "x"})

    assert refused.status_code == 400, refused.text
    assert f"cannot be proposed on a vulnerability: {path}" in refused.json()["title"]


@pytest.mark.requirement("SF-103")
async def test_a_value_its_owner_could_not_accept_is_refused_at_filing(client, world):
    """Parsed against the type's definition, so the owner is never shown one it must refuse."""
    target = await published_advisory(client, world)

    refused = await propose(
        client, world["vendor"]["headers"], target, {"workaround_available": "yes"}
    )

    assert refused.status_code == 400, refused.text
    assert "workaround_available" in refused.json()["title"]


@pytest.mark.requirement("SF-103")
async def test_a_target_the_proposer_cannot_read_is_one_answer(client, world):
    """An id never distributed to it reads exactly as an id that does not exist (SF-47)."""
    draft_id = f"vulnerability--{uuid.uuid4()}"
    filed = await file(client, world["owner"]["pem"], [advisory(draft_id)])
    assert filed.status_code == 201, filed.text

    undistributed = await propose(client, world["vendor"]["headers"], draft_id, {FIXED: ["1"]})
    absent = await propose(
        client, world["vendor"]["headers"], f"vulnerability--{uuid.uuid4()}", {FIXED: ["1"]}
    )

    assert (undistributed.status_code, absent.status_code) == (404, 404)
    assert undistributed.content == absent.content


@pytest.mark.requirement("SF-103")
async def test_a_firm_does_not_propose_on_its_own_object(client, session, world):
    target = await published_advisory(client, world)

    refused = await propose(client, world["owner"]["headers"], target, {FIXED: ["4.2.1"]})

    assert refused.status_code == 403, refused.text
    assert "proposal_on_own_object" in await _denials(session)


# ---------------------------------------------------------------------------
# Who reads it, and that members never do
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-103")
async def test_a_proposal_is_read_by_its_proposer_its_owner_and_the_isac_alone(client, world):
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target)
    url = f"{PROPOSALS}/{proposal_id}"

    owner = await client.get(url, headers=world["owner"]["headers"])
    isac = await client.get(url, headers=world["editor"])
    third = await client.get(url, headers=world["third"]["headers"])
    absent = await client.get(f"{PROPOSALS}/{uuid.uuid4()}", headers=world["third"]["headers"])

    assert (owner.status_code, isac.status_code) == (200, 200)
    assert owner.json()["decides"] is True
    assert (third.status_code, third.content) == (404, absent.content)
    listed = await client.get(PROPOSALS, headers=world["third"]["headers"])
    assert listed.json() == []
    assert [
        p["id"] for p in (await client.get(PROPOSALS, headers=world["owner"]["headers"])).json()
    ] == [proposal_id]


@pytest.mark.requirement("SF-103")
async def test_an_anonymous_proposer_is_not_named_to_the_owner(client, world):
    target = await published_advisory(client, world)
    anonymous = await proposed(client, world, target)
    credited = await proposed(client, world, target, {FIXED: ["4.2.2"]}, credit=True)

    shown = {
        proposal_id: (
            await client.get(f"{PROPOSALS}/{proposal_id}", headers=world["owner"]["headers"])
        ).json()["proposer_org_id"]
        for proposal_id in (anonymous, credited)
    }

    assert shown == {anonymous: None, credited: str(world["vendor"]["org"].id)}


@pytest.mark.requirement("SF-103")
async def test_a_proposal_stores_no_object_and_is_never_sent_for_review(client, session, world):
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target)

    submitted = await client.post(
        f"{API}/{proposal_id}/submit", json={}, headers=world["vendor"]["headers"]
    )
    amended = await client.patch(
        f"{API}/{proposal_id}",
        json={"version": 1, "title": "Sent"},
        headers=world["vendor"]["headers"],
    )

    assert submitted.status_code == 409, submitted.text
    assert PROPOSALS_HAVE_THEIR_OWN_VERBS in submitted.json()["title"]
    assert amended.status_code == 400, amended.text
    assert PROPOSALS_HAVE_THEIR_OWN_VERBS in amended.json()["title"]
    row = await session.get(Submission, uuid.UUID(proposal_id))
    assert (row.kind, row.state) == (SubmissionKind.PROPOSAL, SubmissionState.DRAFT)
    objects = await session.scalar(
        select(func.count()).where(StixObject.submission_id == uuid.UUID(proposal_id))
    )
    assert objects == 0


# ---------------------------------------------------------------------------
# Accepting
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-103")
async def test_the_owner_accepts_by_filing_its_own_next_version(client, session, world):
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target)

    accepted = await client.post(
        f"{PROPOSALS}/{proposal_id}/accept", headers=world["owner"]["headers"]
    )

    assert accepted.status_code == 201, accepted.text
    draft_id = accepted.json()["submission_id"]
    draft = await client.get(f"{API}/{draft_id}", headers=world["owner"]["headers"])
    assert (draft.json()["state"], draft.json()["kind"]) == ("draft", "content")
    raw = await stored(session, draft_id)
    body = raw["extensions"][AIVS_INTEL_EXTENSION_ID]
    assert body["affected_products"][0]["fixed_versions"] == ["4.2.1"]
    assert raw["modified"] > STAMP
    provenance = raw["extensions"][AIVS_PROVENANCE_1_1_EXTENSION_ID]
    assert provenance["proposals"] == [{"properties": [FIXED]}]
    assert provenance["generated_by"] == "our triage desk", "the owner's claim is kept"
    assert AIVS_PROVENANCE_EXTENSION_ID not in raw["extensions"], "one provenance body"
    decided = await session.get(SubmissionProposal, uuid.UUID(proposal_id))
    assert (decided.outcome, str(decided.accepted_submission_id)) == (
        ProposalOutcome.ACCEPTED,
        draft_id,
    )


@pytest.mark.requirement("SF-103")
async def test_an_accepted_version_is_reviewed_and_distributed_as_any_other(client, session, world):
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target)
    accepted = await client.post(
        f"{PROPOSALS}/{proposal_id}/accept", headers=world["owner"]["headers"]
    )
    draft_id = accepted.json()["submission_id"]

    validated = await submit_and_validate(client, world["owner"]["pem"], draft_id, world["editor"])
    published = await distribute(client, draft_id, world["editor"], world["circle"])

    assert (validated.status_code, published.status_code) == (200, 200), validated.text
    provenance = (await stored(session, draft_id))["extensions"][AIVS_PROVENANCE_1_1_EXTENSION_ID]
    assert provenance["human_reviewed_by_ref"].startswith("identity--")
    assert provenance["proposals"] == [{"properties": [FIXED]}]


@pytest.mark.requirement("SF-103")
async def test_an_anonymous_proposer_is_named_nowhere_in_the_owners_object(client, session, world):
    """Readers of the owner's object are not the proposer's circle (SF-85)."""
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target)
    draft_id = (
        await client.post(f"{PROPOSALS}/{proposal_id}/accept", headers=world["owner"]["headers"])
    ).json()["submission_id"]
    await submit_and_validate(client, world["owner"]["pem"], draft_id, world["editor"])
    await distribute(client, draft_id, world["editor"], world["circle"])

    vendor = world["vendor"]["org"]
    text = json.dumps(await stored(session, draft_id))
    named = [
        value for value in (vendor.stix_identity_id, str(vendor.id), vendor.slug) if value in text
    ]
    assert named == []
    assert "proposer_ref" not in text


@pytest.mark.requirement("SF-103")
async def test_a_credited_proposer_is_named_by_its_identity(client, session, world):
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target, credit=True)

    accepted = await client.post(
        f"{PROPOSALS}/{proposal_id}/accept", headers=world["owner"]["headers"]
    )

    raw = await stored(session, accepted.json()["submission_id"])
    assert raw["extensions"][AIVS_PROVENANCE_1_1_EXTENSION_ID]["proposals"] == [
        {"properties": [FIXED], "proposer_ref": world["vendor"]["org"].stix_identity_id}
    ]


@pytest.mark.requirement("SF-103")
async def test_a_proposal_against_an_older_version_is_not_accepted(client, world):
    """Its values were chosen against the version it names, not the owner's newer one."""
    stix_id = f"vulnerability--{uuid.uuid4()}"
    await publish(client, world, [advisory(stix_id)])
    proposal_id = await proposed(client, world, stix_id)
    await publish(client, world, [advisory(stix_id, modified=LATER)])

    refused = await client.post(
        f"{PROPOSALS}/{proposal_id}/accept", headers=world["owner"]["headers"]
    )

    assert refused.status_code == 409, refused.text
    assert "newer version" in refused.json()["title"]


@pytest.mark.requirement("SF-103")
async def test_only_the_owner_accepts_or_declines(client, world):
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target)

    answers = {
        who: (
            (await client.post(f"{PROPOSALS}/{proposal_id}/accept", headers=headers)).status_code,
            (await client.post(f"{PROPOSALS}/{proposal_id}/decline", headers=headers)).status_code,
        )
        for who, headers in (
            ("proposer", world["vendor"]["headers"]),
            ("isac editor", world["editor"]),
            ("third firm", world["third"]["headers"]),
        )
    }

    assert answers == {"proposer": (403, 403), "isac editor": (403, 403), "third firm": (404, 404)}


@pytest.mark.requirement("SF-103")
async def test_a_proposal_is_decided_once(client, world):
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target)
    headers = world["owner"]["headers"]
    first = await client.post(f"{PROPOSALS}/{proposal_id}/accept", headers=headers)

    again = await client.post(f"{PROPOSALS}/{proposal_id}/accept", headers=headers)
    declined = await client.post(f"{PROPOSALS}/{proposal_id}/decline", headers=headers)

    assert first.status_code == 201, first.text
    assert (again.status_code, declined.status_code) == (400, 400)
    assert "already accepted" in again.json()["title"]


@pytest.mark.requirement("SF-103")
async def test_the_proposer_withdraws_and_the_owner_declines(client, session, world):
    target = await published_advisory(client, world)
    withdrawn = await proposed(client, world, target)
    declined = await proposed(client, world, target, {FIXED: ["4.2.2"]})

    by_owner = await client.post(
        f"{PROPOSALS}/{withdrawn}/withdraw", headers=world["owner"]["headers"]
    )
    by_proposer = await client.post(
        f"{PROPOSALS}/{withdrawn}/withdraw", headers=world["vendor"]["headers"]
    )
    decline = await client.post(
        f"{PROPOSALS}/{declined}/decline", headers=world["owner"]["headers"]
    )

    assert (by_owner.status_code, by_proposer.status_code, decline.status_code) == (403, 204, 204)
    outcomes = {
        proposal_id: (await session.get(SubmissionProposal, uuid.UUID(proposal_id))).outcome
        for proposal_id in (withdrawn, declined)
    }
    assert outcomes == {withdrawn: ProposalOutcome.WITHDRAWN, declined: ProposalOutcome.DECLINED}
    states = {
        (await session.get(Submission, uuid.UUID(proposal_id))).state
        for proposal_id in (withdrawn, declined)
    }
    assert states == {SubmissionState.WITHDRAWN}


@pytest.mark.requirement("SF-103")
async def test_an_accepted_drafts_objects_cannot_be_replaced(client, world):
    """Provenance says which values were proposed; a new bundle would make that false."""
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target)
    draft_id = (
        await client.post(f"{PROPOSALS}/{proposal_id}/accept", headers=world["owner"]["headers"])
    ).json()["submission_id"]
    url, headers = f"{API}/{draft_id}", world["owner"]["headers"]

    replaced = await client.patch(
        url,
        json={
            "version": 1,
            "bundle": {
                "type": "bundle",
                "id": f"bundle--{uuid.uuid4()}",
                "objects": [advisory(target, modified=LATER)],
            },
        },
        headers=headers,
    )
    retitled = await client.patch(
        url, json={"version": 1, "title": "Fixed in 4.2.1"}, headers=headers
    )

    assert replaced.status_code == 400, replaced.text
    assert ACCEPTED_PROPOSAL_IS_FIXED in replaced.json()["title"]
    assert retitled.status_code == 200, retitled.text


# ---------------------------------------------------------------------------
# The AI gate keys on property provenance
# ---------------------------------------------------------------------------
async def _accepted_restart(client, world, *, by: str) -> tuple[str, str]:
    """``by`` proposes a system restart on the owner's workaround; the owner accepts."""
    action = workaround(restart_required="service")
    await publish(client, world, [action])
    proposal_id = await proposed(client, world, action["id"], {"restart_required": "system"}, by=by)
    accepted = await client.post(
        f"{PROPOSALS}/{proposal_id}/accept", headers=world["owner"]["headers"]
    )
    assert accepted.status_code == 201, accepted.text
    return action["id"], accepted.json()["submission_id"]


@pytest.mark.requirement("SF-103", "SF-6")
async def test_a_machines_accepted_value_needs_an_editors_acknowledgement(client, world):
    """An owner clicking accept is not an editor reading what the machine said."""
    action_id, draft_id = await _accepted_restart(client, world, by="robot")

    refused = await submit_and_validate(client, world["owner"]["pem"], draft_id, world["editor"])
    named = await client.post(
        f"{API}/{draft_id}/validate",
        json={"acknowledge": [f"{action_id}:restart_required"]},
        headers=world["editor"],
    )

    assert refused.status_code == 409, refused.text
    assert f"{action_id}:restart_required" in refused.json()["title"]
    assert named.status_code == 200, named.text


@pytest.mark.requirement("SF-103", "SF-6")
async def test_a_persons_accepted_value_needs_no_acknowledgement(client, world):
    _action_id, draft_id = await _accepted_restart(client, world, by="vendor")

    validated = await submit_and_validate(client, world["owner"]["pem"], draft_id, world["editor"])

    assert validated.status_code == 200, validated.text


@pytest.mark.requirement("SF-103")
async def test_an_accept_waits_for_a_decision_in_flight_and_then_sees_it(
    client, open_session, world
):
    """Accept vs decline under the proposal's row lock (CLAUDE.md section 5).

    The decision is taken on another connection and holds the row. An accept
    that read the row without the lock found it open, filed the owner's
    version, and wrote "accepted" over the decline once the lock let it.
    Waiting is not enough to show the lock -- that accept also waited, at its
    own update -- so the test asserts what it then saw.
    """
    target = await published_advisory(client, world)
    proposal_id = await proposed(client, world, target)
    deciding = open_session()
    held = await deciding.get(
        SubmissionProposal, uuid.UUID(proposal_id), with_for_update=True, populate_existing=True
    )
    held.outcome = ProposalOutcome.DECLINED
    held.decided_at = dt.datetime.now(dt.UTC)
    await deciding.flush()

    blocked, task = await is_blocked(
        client.post(f"{PROPOSALS}/{proposal_id}/accept", headers=world["owner"]["headers"])
    )
    await deciding.commit()
    accepted = await task

    assert blocked, "the accept must wait for the decision in flight"
    assert accepted.status_code == 400, accepted.text
    assert "already declined" in accepted.json()["title"]
