"""Salesforce proposes changes to members' mail domains; membership staff decide (Q44).

The Salesforce read itself is tested in ``test_salesforce_sync``; this is what
the sync does with what it read, and what staff can do about it.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from aivs_schemas.enums import (
    MailDomainChangeKind,
    MailDomainChangeStatus,
    OperatorRole,
    OrgStatus,
    OrgType,
)
from aivs_server.audit.log import AuditAction
from aivs_server.db.models import AuditLog, MailDomainChange
from aivs_server.services.detections import RULES, run_detections
from aivs_server.services.mail_domain_changes import (
    DomainChange,
    plan_domain_changes,
    record_domain_plan,
)
from tests.conftest import proxy_headers

pytestmark = pytest.mark.db

API = "/api/v1"
ADD = MailDomainChangeKind.ADD
REMOVE = MailDomainChangeKind.REMOVE
BANK = uuid.UUID(int=1)
MERIDIAN = uuid.UUID(int=2)
ACCOUNT = "001A000001AbCdEFGH"


# ---------------------------------------------------------------------------
# The plan, without the database
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-105")
def test_the_plan_adds_what_the_source_claims_and_removes_what_it_dropped():
    plan = plan_domain_changes(
        claimed_elsewhere=frozenset(),
        recorded={BANK: frozenset({"old.example", "kept.example"})},
        claimed={BANK: frozenset({"kept.example", "new.example"})},
    )
    assert plan.proposals == {
        DomainChange(BANK, "new.example", ADD),
        DomainChange(BANK, "old.example", REMOVE),
    }
    assert plan.conflicts == frozenset()


@pytest.mark.requirement("SF-105")
def test_a_domain_claimed_for_two_members_is_a_conflict_for_both_and_a_proposal_for_neither():
    plan = plan_domain_changes(
        claimed_elsewhere=frozenset(),
        recorded={},
        claimed={BANK: frozenset({"shared.example"}), MERIDIAN: frozenset({"shared.example"})},
    )
    assert plan.proposals == frozenset()
    assert plan.conflicts == {
        DomainChange(BANK, "shared.example", ADD),
        DomainChange(MERIDIAN, "shared.example", ADD),
    }


@pytest.mark.requirement("SF-105")
def test_an_organisation_the_source_did_not_answer_for_loses_nothing():
    """An Account Salesforce did not return says nothing about its domains;
    reading silence as "none" would propose removing every one of them."""
    plan = plan_domain_changes(
        claimed_elsewhere=frozenset(),
        recorded={BANK: frozenset({"bank.example"}), MERIDIAN: frozenset({"meridian.example"})},
        claimed={BANK: frozenset({"bank.example"})},
    )
    assert plan.answered == {BANK}
    assert plan.proposals == frozenset()


# ---------------------------------------------------------------------------
# What the sync records
# ---------------------------------------------------------------------------
@pytest.fixture
async def bank(make_org):
    return await make_org("bank", org_type=OrgType.GSIB)


@pytest.fixture
async def meridian(make_org):
    return await make_org("meridian", org_type=OrgType.GSIB)


def account_of(org) -> str:
    """An 18-character Account id for a firm the test has not linked itself."""
    return f"001A{org.id.hex[:14]}"


async def sync(session, claimed: dict) -> None:
    """What one run of the job records: each firm's Account, as currently linked
    (linked here first if the test has not), with the domains Salesforce lists."""
    by_account = {}
    for org, domains in claimed.items():
        await session.refresh(org)
        if org.salesforce_account_id is None:
            org.salesforce_account_id = account_of(org)
        by_account[org.salesforce_account_id] = frozenset(domains)
    await session.commit()
    await record_domain_plan(session, claimed_by_account=by_account, now=dt.datetime.now(dt.UTC))
    await session.commit()


async def rows(session, org) -> list[tuple[str, str, str, bool]]:
    found = await session.scalars(
        select(MailDomainChange)
        .where(MailDomainChange.org_id == org.id)
        .order_by(MailDomainChange.proposed_at, MailDomainChange.domain)
        .execution_options(populate_existing=True)
    )
    return [(row.domain, row.kind.value, row.status.value, row.closed_at is None) for row in found]


async def listed(client, headers) -> list[dict]:
    response = await client.get(f"{API}/mail-domain-changes", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()["changes"]


async def change_id(client, headers, domain: str) -> str:
    return next(c["id"] for c in await listed(client, headers) if c["domain"] == domain)


async def recorded(client, headers, org) -> list[str]:
    response = await client.get(f"{API}/orgs/{org.id}/mail-domains", headers=headers)
    return response.json()["domains"]


@pytest.mark.requirement("SF-105")
async def test_a_claim_is_proposed_once_and_records_nothing_until_approved(
    client, session, isac, bank
):
    _isac_org, headers = isac

    await sync(session, {bank: {"bank.example"}})
    await sync(session, {bank: {"bank.example"}})

    assert await rows(session, bank) == [("bank.example", "add", "pending", True)]
    assert await recorded(client, headers, bank) == []
    proposed = await session.scalars(
        select(AuditLog.details).where(AuditLog.action == AuditAction.MAIL_DOMAIN_CHANGE_PROPOSED)
    )
    assert [d["domain"] for d in proposed.all()] == ["bank.example"]


@pytest.mark.requirement("SF-105")
async def test_approving_records_the_domain_through_the_ordinary_writer(
    client, session, isac, bank
):
    _isac_org, headers = isac
    await sync(session, {bank: {"bank.example"}})

    approved = await client.post(
        f"{API}/mail-domain-changes/{await change_id(client, headers, 'bank.example')}/approve",
        headers=headers,
    )

    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert await recorded(client, headers, bank) == ["bank.example"]
    actions = (
        await session.scalars(
            select(AuditLog.action)
            .where(AuditLog.action.in_(["org.mail_domain.added", "mail_domain_change.approved"]))
            .order_by(AuditLog.id)
        )
    ).all()
    assert actions == [AuditAction.ORG_MAIL_DOMAIN_ADDED, AuditAction.MAIL_DOMAIN_CHANGE_APPROVED]
    await sync(session, {bank: {"bank.example"}})
    assert await listed(client, headers) == [], "nothing left to propose"


@pytest.mark.requirement("SF-105")
async def test_a_removal_is_proposed_and_approved_like_an_addition(client, session, isac, bank):
    _isac_org, headers = isac
    await sync(session, {bank: {"bank.example"}})
    await client.post(
        f"{API}/mail-domain-changes/{await change_id(client, headers, 'bank.example')}/approve",
        headers=headers,
    )

    await sync(session, {bank: set()})
    [change] = await listed(client, headers)
    assert (change["domain"], change["kind"]) == ("bank.example", "remove")
    assert await recorded(client, headers, bank) == ["bank.example"], "not until approved"
    await client.post(f"{API}/mail-domain-changes/{change['id']}/approve", headers=headers)

    assert await recorded(client, headers, bank) == []


@pytest.mark.requirement("SF-105")
async def test_a_rejection_holds_until_the_source_stops_asking(client, session, isac, bank):
    _isac_org, headers = isac
    await sync(session, {bank: {"wrong.example"}})
    rejected = await client.post(
        f"{API}/mail-domain-changes/{await change_id(client, headers, 'wrong.example')}/reject",
        headers=headers,
    )
    assert rejected.status_code == 200, rejected.text

    await sync(session, {bank: {"wrong.example"}})
    assert await listed(client, headers) == [], "not proposed again every hour"
    assert await recorded(client, headers, bank) == []

    await sync(session, {bank: set()})
    await sync(session, {bank: {"wrong.example"}})
    assert [c["status"] for c in await listed(client, headers)] == ["pending"], (
        "asked for afresh after Salesforce dropped it, so it is a new question"
    )


@pytest.mark.requirement("SF-105")
async def test_a_change_the_source_drops_before_anyone_decides_is_withdrawn(
    client, session, isac, bank
):
    _isac_org, headers = isac
    await sync(session, {bank: {"typo.example"}})
    await sync(session, {bank: set()})

    assert await rows(session, bank) == [("typo.example", "add", "withdrawn", False)]
    assert await listed(client, headers) == []


@pytest.mark.requirement("SF-105")
async def test_a_conflict_cannot_be_approved_and_names_no_winner(
    client, session, isac, bank, meridian
):
    _isac_org, headers = isac
    await sync(session, {bank: {"shared.example"}, meridian: {"shared.example"}})

    changes = await listed(client, headers)
    assert sorted((c["org_id"], c["status"]) for c in changes) == sorted(
        [(str(bank.id), "conflict"), (str(meridian.id), "conflict")]
    )
    for change in changes:
        refused = await client.post(
            f"{API}/mail-domain-changes/{change['id']}/approve", headers=headers
        )
        assert refused.status_code == 409
        assert "conflict" in refused.json()["title"]
    assert await recorded(client, headers, bank) == []
    assert await recorded(client, headers, meridian) == []

    await sync(session, {bank: {"shared.example"}, meridian: set()})
    assert [(c["org_id"], c["status"]) for c in await listed(client, headers)] == [
        (str(bank.id), "pending")
    ]


@pytest.mark.requirement("SF-105")
async def test_moving_a_domain_needs_the_removal_approved_first(
    client, session, isac, bank, meridian
):
    """The writer's one-firm rule holds for an approval as for a typed domain."""
    _isac_org, headers = isac
    await sync(session, {bank: {"moved.example"}})
    await client.post(
        f"{API}/mail-domain-changes/{await change_id(client, headers, 'moved.example')}/approve",
        headers=headers,
    )

    await sync(session, {bank: set(), meridian: {"moved.example"}})
    changes = {c["kind"]: c["id"] for c in await listed(client, headers)}
    early = await client.post(
        f"{API}/mail-domain-changes/{changes['add']}/approve", headers=headers
    )
    assert early.status_code == 409
    assert "recorded for bank" in early.json()["title"]

    await client.post(f"{API}/mail-domain-changes/{changes['remove']}/approve", headers=headers)
    moved = await client.post(
        f"{API}/mail-domain-changes/{changes['add']}/approve", headers=headers
    )
    assert moved.status_code == 200, moved.text
    assert await recorded(client, headers, meridian) == ["moved.example"]


async def test_a_decided_change_cannot_be_decided_again(client, session, isac, bank):
    _isac_org, headers = isac
    await sync(session, {bank: {"bank.example"}})
    target = await change_id(client, headers, "bank.example")
    await client.post(f"{API}/mail-domain-changes/{target}/reject", headers=headers)

    again = await client.post(f"{API}/mail-domain-changes/{target}/approve", headers=headers)

    assert again.status_code == 409
    assert "rejected" in again.json()["title"]


async def test_an_unknown_change_is_not_found(client, isac):
    _isac_org, headers = isac
    for verb in ("approve", "reject"):
        missing = await client.post(
            f"{API}/mail-domain-changes/{uuid.uuid4()}/{verb}", headers=headers
        )
        assert missing.status_code == 404


@pytest.mark.requirement("SF-105")
async def test_a_member_cannot_see_or_decide_its_own_changes(
    client, session, bank, make_cert, make_operator, human_headers
):
    """Deciding is extending the list, which SF-104 reserves to membership staff."""
    await sync(session, {bank: {"bank.example"}})
    [row] = (await session.scalars(select(MailDomainChange))).all()
    pem, _ = await make_cert(bank)
    admin, _seed = await make_operator(bank, roles=(OperatorRole.ORG_ADMIN,))
    headers = await human_headers(admin, pem)

    for attempt in (
        client.get(f"{API}/mail-domain-changes", headers=headers),
        client.post(f"{API}/mail-domain-changes/{row.id}/approve", headers=headers),
        client.put(
            f"{API}/orgs/{bank.id}/salesforce-account",
            json={"salesforce_account_id": ACCOUNT},
            headers=headers,
        ),
        client.post(f"{API}/mail-domain-changes/{row.id}/approve", headers=proxy_headers(pem)),
    ):
        assert (await attempt).status_code == 403
    assert await rows(session, bank) == [("bank.example", "add", "pending", True)]


# ---------------------------------------------------------------------------
# The link to an Account
# ---------------------------------------------------------------------------
async def link(client, headers, org, account):
    return await client.put(
        f"{API}/orgs/{org.id}/salesforce-account",
        json={"salesforce_account_id": account},
        headers=headers,
    )


@pytest.mark.requirement("SF-105")
async def test_an_account_is_one_organisations_in_its_18_character_form(
    client, session, isac, bank, meridian
):
    _isac_org, headers = isac
    assert (await link(client, headers, bank, ACCOUNT)).status_code == 200
    assert (await link(client, headers, meridian, ACCOUNT)).status_code == 409
    assert (await link(client, headers, meridian, ACCOUNT[:15])).status_code == 400
    audited = await session.scalar(
        select(AuditLog.details).where(AuditLog.action == AuditAction.ORG_SALESFORCE_ACCOUNT_SET)
    )
    assert audited == {"salesforce_account_id": ACCOUNT, "previous": None}


@pytest.mark.requirement("SF-105")
async def test_relinking_withdraws_what_the_previous_account_proposed(client, session, isac, bank):
    _isac_org, headers = isac
    assert (await link(client, headers, bank, ACCOUNT)).status_code == 200
    await sync(session, {bank: {"bank.example"}})

    assert (await link(client, headers, bank, "001A000001ZzZzZZZZ")).status_code == 200

    assert await rows(session, bank) == [("bank.example", "add", "withdrawn", False)]


@pytest.mark.requirement("SF-105")
async def test_offboarding_unlinks_the_account_and_deletes_its_changes(client, session, isac, bank):
    _isac_org, headers = isac
    assert (await link(client, headers, bank, ACCOUNT)).status_code == 200
    await sync(session, {bank: {"bank.example"}})

    offboarded = await client.post(
        f"{API}/orgs/{bank.id}/offboard",
        json={"reason": "membership ended, ticket 7", "confirm_slug": "bank"},
        headers=headers,
    )

    assert offboarded.status_code == 200, offboarded.text
    await session.refresh(bank)
    assert bank.salesforce_account_id is None
    assert await rows(session, bank) == []


# ---------------------------------------------------------------------------
# Staff hear about it
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-105")
async def test_a_proposal_and_a_conflict_each_raise_an_alert_from_the_real_rows(
    session, bank, meridian
):
    await sync(session, {bank: {"bank.example", "shared.example"}, meridian: {"shared.example"}})

    found = await run_detections(
        session,
        quarantine_policy="propose",
        now=dt.datetime.now(dt.UTC),
        rules=[
            rule
            for rule in RULES
            if rule.name in {"mail_domain_change_proposed", "mail_domain_conflict"}
        ],
    )

    assert sorted(finding.rule for finding in found) == [
        "mail_domain_change_proposed",
        "mail_domain_conflict",
        "mail_domain_conflict",
    ]


async def test_the_open_index_refuses_a_second_open_row_for_one_change(session, bank):
    await sync(session, {bank: {"bank.example"}})
    session.add(
        MailDomainChange(
            org_id=bank.id,
            domain="bank.example",
            kind=ADD,
            status=MailDomainChangeStatus.PENDING,
            proposed_at=dt.datetime.now(dt.UTC),
        )
    )
    with pytest.raises(Exception, match="uq_mail_domain_changes_one_open"):
        await session.commit()


# ---------------------------------------------------------------------------
# T22's review: the link at record time, conflicts that outlive a silent run,
# the Account in any case, and who can read that a proposal exists
# ---------------------------------------------------------------------------
async def record_by_account(session, by_account: dict) -> None:
    """The job's second step on its own: what it read, recorded now."""
    await record_domain_plan(
        session,
        claimed_by_account={account: frozenset(domains) for account, domains in by_account.items()},
        now=dt.datetime.now(dt.UTC),
    )
    await session.commit()


@pytest.mark.requirement("SF-105")
@pytest.mark.parametrize("meanwhile", ["relinked", "unlinked", "offboarded"])
async def test_an_answer_read_before_the_link_changed_proposes_nothing(session, bank, meanwhile):
    """The job reads the links, goes out to Salesforce, then records. A link that
    changed in between must not have the old Account's domains filed under it."""
    bank.salesforce_account_id = ACCOUNT
    await session.commit()
    read_while_linked = {ACCOUNT: {"old-account.example"}}
    if meanwhile == "relinked":
        bank.salesforce_account_id = "001A000001ZzZzZZZZ"
    elif meanwhile == "unlinked":
        bank.salesforce_account_id = None
    else:
        bank.status = OrgStatus.OFFBOARDED
    await session.commit()

    await record_by_account(session, read_while_linked)

    assert await rows(session, bank) == []


async def test_an_account_is_matched_to_its_firm_in_any_case(session, bank):
    bank.salesforce_account_id = ACCOUNT.lower()
    await session.commit()

    await record_by_account(session, {ACCOUNT.upper(): {"bank.example"}})

    assert await rows(session, bank) == [("bank.example", "add", "pending", True)]


@pytest.mark.requirement("SF-105")
async def test_a_conflict_stays_a_conflict_while_one_claimant_goes_unread(
    client, session, isac, bank, meridian
):
    _isac_org, headers = isac
    await sync(session, {bank: {"shared.example"}, meridian: {"shared.example"}})

    # Meridian's Account is not returned this run (or its field is unreadable).
    await record_by_account(session, {bank.salesforce_account_id: {"shared.example"}})

    assert [c["status"] for c in await listed(client, headers)] == ["conflict", "conflict"]


@pytest.mark.requirement("SF-105")
async def test_a_new_claim_makes_another_firms_pending_claim_a_conflict(
    client, session, isac, bank, meridian
):
    _isac_org, headers = isac
    await sync(session, {meridian: {"shared.example"}})
    await sync(session, {bank: set()})  # links bank; Meridian is not answered from here on

    await record_by_account(session, {bank.salesforce_account_id: {"shared.example"}})

    assert sorted((c["org_id"], c["status"]) for c in await listed(client, headers)) == sorted(
        [(str(bank.id), "conflict"), (str(meridian.id), "conflict")]
    )


@pytest.mark.requirement("SF-105")
async def test_one_account_cannot_be_linked_twice_by_changing_its_case(
    client, isac, bank, meridian
):
    _isac_org, headers = isac
    assert (await link(client, headers, bank, ACCOUNT)).status_code == 200
    assert (await link(client, headers, meridian, ACCOUNT.lower())).status_code == 409


@pytest.mark.requirement("SF-105")
async def test_a_proposal_is_recorded_under_no_firm_so_its_auditor_cannot_read_it(
    session, bank, meridian
):
    """A conflict row filed under a member would tell that member's own auditor
    that another firm's Account lists a domain it claims."""
    await sync(session, {bank: {"shared.example"}, meridian: {"shared.example"}})

    audited = (
        await session.execute(
            select(AuditLog.org_id, AuditLog.details).where(
                AuditLog.action.in_(["mail_domain_change.proposed", "mail_domain_change.conflict"])
            )
        )
    ).all()
    assert audited
    assert {org_id for org_id, _details in audited} == {None}
    assert {details["org_id"] for _org_id, details in audited} == {str(bank.id), str(meridian.id)}
