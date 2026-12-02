"""Changes to members' mail domains that Salesforce proposes and staff decide (Q44).

A member's mail domains decide where its people's mail is filed and which
SSO identities link to it (Q41, SF-104). An ISAC that keeps those domains in
Salesforce wants them read from there, but then an edit in Salesforce would
decide both, putting Salesforce inside the trust boundary. Mike's answer to
Q44 keeps it outside: the hourly sync only *proposes*, and membership staff
approve each change. An approved change goes through the same writer a domain
typed by hand does (``services.mail_domains``), so every rule of SF-104
(one firm per domain, offboarded firms get none) applies unchanged.

The sync reads only organisations that membership staff linked to an Account
(``organizations.salesforce_account_id``), and answers only for those the
Account was read for: an Account Salesforce did not return proposes nothing,
rather than proposing the removal of every domain the organisation has.

A domain Salesforce lists for two organisations is a *conflict*, recorded
for each organisation that would gain it and approvable by nobody; the server
never picks a firm. It clears when Salesforce stops listing it twice.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from aivs_schemas.enums import MailDomainChangeKind, MailDomainChangeStatus, OrgStatus
from aivs_server.audit.log import AuditAction, record
from aivs_server.auth.context import AuthContext
from aivs_server.db.models import MailDomainChange, Organization, OrgMailDomain
from aivs_server.services.mail_domains import add_mail_domain, remove_mail_domain
from aivs_server.services.org_status import load_org_for_update

__all__ = [
    "DomainChange",
    "DomainChangeNotFoundError",
    "DomainPlan",
    "MailDomainChangeError",
    "approve_domain_change",
    "linked_accounts",
    "open_domain_changes",
    "plan_domain_changes",
    "record_domain_plan",
    "reject_domain_change",
    "set_salesforce_account",
    "withdraw_open_changes",
]

#: An offboarded organisation is read for nothing: its domains were freed for
#: other members, and proposing them back would hold them for a firm that is gone.
_READ_FOR = Organization.status != OrgStatus.OFFBOARDED
_ADD = MailDomainChangeKind.ADD
_REMOVE = MailDomainChangeKind.REMOVE
_PENDING = MailDomainChangeStatus.PENDING
_CONFLICT = MailDomainChangeStatus.CONFLICT
_REJECTED = MailDomainChangeStatus.REJECTED


class MailDomainChangeError(ValueError):
    """A change that cannot be decided, or a link that cannot be set, as asked."""


class DomainChangeNotFoundError(LookupError):
    """No change has that id. Its own type, so a route's 404 cannot be a
    ``KeyError`` from somewhere inside the writer it calls."""


@dataclass(frozen=True, slots=True, order=True)
class DomainChange:
    org_id: uuid.UUID
    domain: str
    kind: MailDomainChangeKind


@dataclass(frozen=True, slots=True)
class DomainPlan:
    """What the source asks for: the organisations it answered for, and per change
    whether it may be approved (``proposals``) or is contested (``conflicts``)."""

    answered: frozenset[uuid.UUID]
    proposals: frozenset[DomainChange]
    conflicts: frozenset[DomainChange]

    def wanted_status(self, change: DomainChange) -> MailDomainChangeStatus | None:
        if change in self.conflicts:
            return _CONFLICT
        if change in self.proposals:
            return _PENDING
        return None


# ---------------------------------------------------------------------------
# Planning, without the database
# ---------------------------------------------------------------------------
def plan_domain_changes(
    *,
    recorded: Mapping[uuid.UUID, frozenset[str]],
    claimed: Mapping[uuid.UUID, frozenset[str]],
    claimed_elsewhere: frozenset[str],
) -> DomainPlan:
    """Compare what AIVS records with what the source claims, for the organisations
    the source answered for (the keys of ``claimed``).

    ``claimed_elsewhere`` is every domain an organisation *not* answered this
    run still has an open addition for. A domain is contested if two answered
    organisations claim it or one does and another's claim is still open: a
    conflict must not turn approvable because one claimant's Account went
    unread for an hour.
    """
    claimants = Counter(domain for domains in claimed.values() for domain in domains)
    contested = {domain for domain, count in claimants.items() if count > 1} | claimed_elsewhere
    additions = {
        DomainChange(org_id, domain, _ADD)
        for org_id, domains in claimed.items()
        for domain in domains - recorded.get(org_id, frozenset())
    }
    removals = {
        DomainChange(org_id, domain, _REMOVE)
        for org_id, domains in claimed.items()
        for domain in recorded.get(org_id, frozenset()) - domains
    }
    conflicts = {change for change in additions if change.domain in contested}
    return DomainPlan(
        answered=frozenset(claimed),
        proposals=frozenset((additions - conflicts) | removals),
        conflicts=frozenset(conflicts),
    )


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------
async def linked_accounts(session: AsyncSession) -> list[str]:
    """Every Account the sync reads, as staff typed it.

    Which organisation each is read for is decided again when the answer is
    recorded (``record_domain_plan``), not here: a link can change while the
    sync is out on the network.
    """
    rows = await session.scalars(
        select(Organization.salesforce_account_id)
        .where(Organization.salesforce_account_id.is_not(None), _READ_FOR)
        .order_by(Organization.salesforce_account_id)
    )
    return [account for account in rows.all() if account is not None]


async def open_domain_changes(session: AsyncSession) -> list[MailDomainChange]:
    """What waits for staff, conflicts included, oldest first; rejections are not listed."""
    rows = await session.scalars(
        select(MailDomainChange)
        .where(MailDomainChange.status.in_((_PENDING, _CONFLICT)))
        .order_by(MailDomainChange.proposed_at, MailDomainChange.domain)
    )
    return list(rows.all())


async def _recorded_domains(
    session: AsyncSession, org_ids: frozenset[uuid.UUID]
) -> dict[uuid.UUID, frozenset[str]]:
    rows = await session.execute(
        select(OrgMailDomain.org_id, OrgMailDomain.domain).where(OrgMailDomain.org_id.in_(org_ids))
    )
    recorded: dict[uuid.UUID, set[str]] = {}
    for org_id, domain in rows.tuples():
        recorded.setdefault(org_id, set()).add(domain)
    return {org_id: frozenset(domains) for org_id, domains in recorded.items()}


# ---------------------------------------------------------------------------
# Recording what the sync found
# ---------------------------------------------------------------------------
async def record_domain_plan(
    session: AsyncSession,
    *,
    claimed_by_account: Mapping[str, frozenset[str]],
    now: dt.datetime,
) -> DomainPlan:
    """Bring the open changes of the answered organisations into line with what the
    source claims for their Accounts. Does not commit.

    Each Account is resolved to its organisation here, under the
    organisation's row lock, so a relink, unlink or offboarding while the sync
    was reading Salesforce drops that Account's answer rather than filing it
    under a link that no longer exists. The open rows are locked before the
    recorded domains are read, so a change staff approve meanwhile is either
    seen as recorded here or waited for; the sync never reopens a change a
    person has just closed. Locks are taken organisation first, then changes,
    as every other writer of these rows takes them.
    """
    claimed = await _claims_by_current_link(session, claimed_by_account)
    answered = frozenset(claimed)
    open_rows = await _lock_open_changes(session, answered)
    plan = plan_domain_changes(
        recorded=await _recorded_domains(session, answered),
        claimed=claimed,
        claimed_elsewhere=await _open_additions_outside(session, answered),
    )
    for row in open_rows.values():
        await _settle_open_change(session, row, plan.wanted_status(_key(row)), now)
    for change in sorted(plan.proposals.difference(open_rows)):
        await _open_change(session, change, _PENDING, now)
    for change in sorted(plan.conflicts.difference(open_rows)):
        await _open_change(session, change, _CONFLICT, now)
    await _contest_elsewhere(session, plan, answered)
    return plan


async def _claims_by_current_link(
    session: AsyncSession, claimed_by_account: Mapping[str, frozenset[str]]
) -> dict[uuid.UUID, frozenset[str]]:
    by_account = {account.upper(): domains for account, domains in claimed_by_account.items()}
    linked = await session.execute(
        select(Organization.id, Organization.salesforce_account_id)
        .where(func.upper(Organization.salesforce_account_id).in_(by_account), _READ_FOR)
        .order_by(Organization.id)
        .with_for_update(of=Organization)
    )
    return {
        org_id: by_account[account.upper()]
        for org_id, account in linked.tuples()
        if account is not None
    }


async def _open_additions_outside(
    session: AsyncSession, answered: frozenset[uuid.UUID]
) -> frozenset[str]:
    rows = await session.scalars(
        select(MailDomainChange.domain).where(
            MailDomainChange.kind == _ADD,
            MailDomainChange.status.in_((_PENDING, _CONFLICT)),
            MailDomainChange.org_id.not_in(answered),
        )
    )
    return frozenset(rows.all())


async def _contest_elsewhere(
    session: AsyncSession, plan: DomainPlan, answered: frozenset[uuid.UUID]
) -> None:
    """A pending addition another organisation still holds, for a domain this run
    found contested, becomes a conflict too: neither claimant is approvable."""
    contested = frozenset(change.domain for change in plan.conflicts)
    if not contested:
        return
    rows = await session.scalars(
        select(MailDomainChange)
        .where(
            MailDomainChange.kind == _ADD,
            MailDomainChange.status == _PENDING,
            MailDomainChange.domain.in_(contested),
            MailDomainChange.org_id.not_in(answered),
        )
        .order_by(MailDomainChange.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    for row in rows.all():
        row.status = _CONFLICT
        await _audit_proposal(session, row)


async def _lock_open_changes(
    session: AsyncSession, org_ids: frozenset[uuid.UUID]
) -> dict[DomainChange, MailDomainChange]:
    rows = await session.scalars(
        select(MailDomainChange)
        .where(MailDomainChange.org_id.in_(org_ids), MailDomainChange.closed_at.is_(None))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return {_key(row): row for row in rows.all()}


def _key(row: MailDomainChange) -> DomainChange:
    return DomainChange(row.org_id, row.domain, row.kind)


async def _settle_open_change(
    session: AsyncSession,
    row: MailDomainChange,
    wanted: MailDomainChangeStatus | None,
    now: dt.datetime,
) -> None:
    """Close what the source no longer asks for; move between pending and conflict.

    An open rejection the source still asks for stays as it is: that is the
    point of keeping it open.
    """
    if wanted is None:
        if row.status is not _REJECTED:
            row.status = MailDomainChangeStatus.WITHDRAWN
        row.closed_at = now
        return
    if row.status is _REJECTED or row.status is wanted:
        return
    row.status = wanted
    await _audit_proposal(session, row)


async def _open_change(
    session: AsyncSession,
    change: DomainChange,
    status: MailDomainChangeStatus,
    now: dt.datetime,
) -> None:
    row = MailDomainChange(
        id=uuid.uuid4(),
        org_id=change.org_id,
        domain=change.domain,
        kind=change.kind,
        status=status,
        proposed_at=now,
    )
    session.add(row)
    await _audit_proposal(session, row)


async def _audit_proposal(session: AsyncSession, row: MailDomainChange) -> None:
    """One row per change proposed or contested, which the detection job turns
    into an alert for the ISAC (``services.detections``)."""
    action = (
        AuditAction.MAIL_DOMAIN_CHANGE_CONFLICT
        if row.status is _CONFLICT
        else AuditAction.MAIL_DOMAIN_CHANGE_PROPOSED
    )
    # Under no organisation, with the member named in the details: filed under
    # the member, a member's own auditor would read that a domain it claims is
    # also claimed by another firm (T22, B-C4). Proposals are the ISAC's.
    await record(
        session,
        action=action,
        resource_type="mail_domain_change",
        resource_id=str(row.id),
        details={"org_id": str(row.org_id), "domain": row.domain, "kind": row.kind.value},
    )


# ---------------------------------------------------------------------------
# Deciding (membership staff; the caller checks policy and commits)
# ---------------------------------------------------------------------------
async def approve_domain_change(
    session: AsyncSession, ctx: AuthContext, *, change_id: uuid.UUID, now: dt.datetime
) -> MailDomainChange:
    """Make the change, through the writer a hand-typed domain uses, and close it.

    ``MailDomainError`` from that writer (another firm holds the domain, the
    firm was offboarded) propagates, and nothing is recorded.
    """
    # The organisation first, then the change: the order the sync, relinking and
    # offboarding lock in, so two of them cannot deadlock on the pair.
    org_id = await session.scalar(
        select(MailDomainChange.org_id).where(MailDomainChange.id == change_id)
    )
    if org_id is None:
        raise DomainChangeNotFoundError(str(change_id))
    organisation = await load_org_for_update(session, org_id)
    change = await _lock_pending(session, change_id)
    if organisation is None or change.org_id != organisation.id:  # pragma: no cover - FK
        raise DomainChangeNotFoundError(str(change_id))
    if change.kind is _ADD:
        await add_mail_domain(
            session, ctx, organisation=organisation, domain=change.domain, now=now
        )
    else:
        await remove_mail_domain(session, ctx, organisation=organisation, domain=change.domain)
    _decide(change, ctx, MailDomainChangeStatus.APPROVED, now)
    change.closed_at = now
    await _audit_decision(session, ctx, change, AuditAction.MAIL_DOMAIN_CHANGE_APPROVED)
    return change


async def reject_domain_change(
    session: AsyncSession, ctx: AuthContext, *, change_id: uuid.UUID, now: dt.datetime
) -> MailDomainChange:
    """Refuse the change. It stays open, so the sync does not propose it again,
    until Salesforce stops asking for it."""
    change = await _lock_pending(session, change_id)
    _decide(change, ctx, _REJECTED, now)
    await _audit_decision(session, ctx, change, AuditAction.MAIL_DOMAIN_CHANGE_REJECTED)
    return change


async def _lock_pending(session: AsyncSession, change_id: uuid.UUID) -> MailDomainChange:
    change = await session.get(
        MailDomainChange, change_id, with_for_update=True, populate_existing=True
    )
    if change is None:
        raise DomainChangeNotFoundError(str(change_id))
    if change.status is not _PENDING:
        reason = f"this change is {change.status.value}, not pending"
        raise MailDomainChangeError(reason)
    return change


def _decide(
    change: MailDomainChange,
    ctx: AuthContext,
    status: MailDomainChangeStatus,
    now: dt.datetime,
) -> None:
    change.status = status
    change.decided_at = now
    change.decided_by_operator_id = ctx.operator_id


async def _audit_decision(
    session: AsyncSession, ctx: AuthContext, change: MailDomainChange, action: str
) -> None:
    await record(
        session,
        action=action,
        ctx=ctx,
        resource_type="mail_domain_change",
        resource_id=str(change.id),
        details={
            "org_id": str(change.org_id),
            "domain": change.domain,
            "kind": change.kind.value,
        },
    )


# ---------------------------------------------------------------------------
# Linking an organisation to its Account (membership staff)
# ---------------------------------------------------------------------------
async def set_salesforce_account(
    session: AsyncSession,
    ctx: AuthContext,
    *,
    organisation: Organization,
    account_id: str | None,
    now: dt.datetime,
) -> None:
    """Link ``organisation`` to the Account its domains are read from, or unlink it.
    Locked by the caller; does not commit.

    Whatever was proposed from the previous Account is withdrawn: it was read
    from a record that no longer speaks for this organisation. An Account
    another organisation holds fails at flush on the unique index, which the
    caller reports as a conflict.
    """
    if organisation.status is OrgStatus.OFFBOARDED:
        reason = f"{organisation.slug} has been offboarded"
        raise MailDomainChangeError(reason)
    previous = organisation.salesforce_account_id
    organisation.salesforce_account_id = account_id
    await session.flush()
    if _folded(previous) != _folded(account_id):
        await withdraw_open_changes(session, organisation.id, now=now)
    await record(
        session,
        action=AuditAction.ORG_SALESFORCE_ACCOUNT_SET,
        ctx=ctx,
        resource_type="organization",
        resource_id=organisation.slug,
        details={"salesforce_account_id": account_id, "previous": previous},
    )


def _folded(account_id: str | None) -> str | None:
    return account_id.upper() if account_id is not None else None


async def withdraw_open_changes(
    session: AsyncSession, org_id: uuid.UUID, *, now: dt.datetime
) -> Sequence[MailDomainChange]:
    """Close every open change of one organisation, as if the source stopped asking."""
    rows = (await _lock_open_changes(session, frozenset({org_id}))).values()
    for row in rows:
        await _settle_open_change(session, row, None, now)
    return list(rows)
