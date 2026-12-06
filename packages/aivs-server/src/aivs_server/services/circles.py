"""Circle membership: bulk addition, and rules that maintain themselves.

An ISAC does not think in individual firms. It thinks "the Section 9 community",
"the GSIBs" — groups it already maintains elsewhere and re-states here every time
a member joins. Two mechanisms reduce that to something an operator can live
with, and the difference between them matters:

**Bulk addition** is ergonomics. Naming thirty organisations in one call instead
of thirty is the same deliberate act, performed once. Nothing about the trust
model changes.

**Rules** are automation. ``Circle.auto_member_org_types`` says "every active
organisation of these types belongs here", and enrolling a firm of that type puts
it in the circle without anyone remembering to. That is the real win — a member
who is covered from day one rather than from whenever someone noticed — and it is
also the sharper edge, because it makes *enrolment* an access grant. Three
choices keep that edge safe:

1. **Rules are materialised, never evaluated at read time.** Reconciliation
   writes ordinary ``circle_memberships`` rows. The visibility predicate, the
   audit trail and the join-time bound all go on working exactly as they do for
   a hand-added member, and "who could see this on 3 March?" remains a query
   against stored rows rather than an attempt to reconstruct what every
   organisation's ``org_type`` used to be.

2. **Reconciliation only touches rows it owns.** ``managed_by_rule`` marks them.
   An organisation an operator added by hand is never removed because a rule
   stopped matching; one an operator deliberately removed is not quietly
   reinstated on the next pass.

3. **A new membership starts now, not at the beginning of time.**
   ``joined_at`` is the moment the row is written, so a firm enrolled
   today receives what is shared from today. Without that bound, a rule would
   hand every newly enrolled organisation the circle's entire back catalogue —
   which is precisely why this module could not be written until
   ``visible_content_clause`` learned about membership start.

**Every edge of an interval is the database's clock.** ``joined_at`` and
``left_at`` are compared with ``date_added``, which is stamped on the
database's clock (``db.clock``). Rule rows took the column default (the
database's transaction start) while removals took the app's clock, so a
replica an hour fast closed an interval an hour late: the member could not be
re-added for that hour, and the hour it was out became readable. The callers
pass ``database_now``; the column default is never relied on.
"""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from aivs_schemas.enums import (
    CIRCLE_ELIGIBLE_ORG_TYPES,
    RULE_ELIGIBLE_ORG_TYPES,
    CircleRole,
    OrgStatus,
    OrgType,
    default_circle_role,
)
from aivs_server.audit.log import AuditAction, record
from aivs_server.auth.context import AuthContext
from aivs_server.auth.policy import is_isac_staff
from aivs_server.db.clock import database_now
from aivs_server.db.models import Circle, CircleMembership, Organization, TaxiiCollection

__all__ = [
    "CircleMembershipError",
    "MembershipStartRefusedError",
    "ReconcileResult",
    "active_circles",
    "add_circle_members",
    "circles_listed_for",
    "open_member_counts",
    "open_members_of",
    "reconcile_circle",
    "reconcile_circles_for_org",
    "remove_circle_member",
    "resolve_organisations",
    "set_taxii_inbox",
    "taxii_inbox_open",
]


class CircleMembershipError(ValueError):
    """A membership change could not be applied as asked."""


class MembershipStartRefusedError(CircleMembershipError):
    """A ``joined_at`` would hand over a period the organisation was out of the circle."""


@dataclass(frozen=True, slots=True)
class ReconcileResult:
    """What one reconciliation pass changed."""

    added: tuple[uuid.UUID, ...] = ()
    removed: tuple[uuid.UUID, ...] = ()

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed)


async def resolve_organisations(
    session: AsyncSession, *, org_ids: list[uuid.UUID], org_slugs: list[str]
) -> list[Organization]:
    """Resolve organisations named by identifier, by slug, or by both.

    Slugs are accepted because that is how the list exists in the world an
    operator is copying from — a regulator's roster, an existing
    community-of-interest sheet — and requiring them to look up thirty UUIDs
    first is how a bulk endpoint ends up unused.

    Every name must resolve. A partial application would leave the operator
    believing a group was complete when it was not, which for a distribution
    list is the failure that matters.
    """
    if not org_ids and not org_slugs:
        msg = "name at least one organisation, by org_ids or org_slugs"
        raise CircleMembershipError(msg)

    found: dict[uuid.UUID, Organization] = {}

    if org_ids:
        rows = (
            (await session.execute(select(Organization).where(Organization.id.in_(org_ids))))
            .scalars()
            .all()
        )
        found.update({org.id: org for org in rows})
        missing_ids = sorted(str(i) for i in set(org_ids) - set(found))
        if missing_ids:
            msg = f"unknown organisation id(s): {', '.join(missing_ids)}"
            raise CircleMembershipError(msg)

    if org_slugs:
        rows = (
            (await session.execute(select(Organization).where(Organization.slug.in_(org_slugs))))
            .scalars()
            .all()
        )
        by_slug = {org.slug: org for org in rows}
        missing_slugs = sorted(set(org_slugs) - set(by_slug))
        if missing_slugs:
            msg = f"unknown organisation slug(s): {', '.join(missing_slugs)}"
            raise CircleMembershipError(msg)
        found.update({org.id: org for org in by_slug.values()})

    return sorted(found.values(), key=lambda org: org.slug)


async def _open_memberships(
    session: AsyncSession, circle_id: uuid.UUID
) -> dict[uuid.UUID, CircleMembership]:
    """Return each organisation's open membership interval in a circle."""
    rows = (
        (
            await session.execute(
                select(CircleMembership).where(
                    CircleMembership.circle_id == circle_id,
                    CircleMembership.left_at.is_(None),
                )
            )
        )
        .scalars()
        .all()
    )
    return {row.org_id: row for row in rows}


def _refuse_unsafe_additions(
    organisations: list[Organization], joined_at: dt.datetime | None, now: dt.datetime
) -> None:
    if joined_at is not None and joined_at > now:
        msg = "a membership cannot start in the future"
        raise CircleMembershipError(msg)
    ineligible = sorted(
        org.slug for org in organisations if org.org_type not in CIRCLE_ELIGIBLE_ORG_TYPES
    )
    if ineligible:
        msg = (
            "these organisations contribute but never read a circle, so cannot be "
            f"members: {', '.join(ineligible)}"
        )
        raise CircleMembershipError(msg)
    quarantined = sorted(org.slug for org in organisations if org.status is OrgStatus.QUARANTINED)
    if quarantined:
        msg = f"quarantined organisations cannot change membership: {', '.join(quarantined)}"
        raise CircleMembershipError(msg)
    offboarded = sorted(org.slug for org in organisations if org.status is OrgStatus.OFFBOARDED)
    if offboarded:
        msg = f"offboarded organisations cannot be members: {', '.join(offboarded)}"
        raise CircleMembershipError(msg)


async def _orgs_that_have_left(
    session: AsyncSession, circle_id: uuid.UUID, org_ids: list[uuid.UUID]
) -> set[uuid.UUID]:
    """The organisations among ``org_ids`` with a closed interval in this circle."""
    return set(
        (
            await session.execute(
                select(CircleMembership.org_id).where(
                    CircleMembership.circle_id == circle_id,
                    CircleMembership.org_id.in_(org_ids),
                    CircleMembership.left_at.is_not(None),
                )
            )
        )
        .scalars()
        .all()
    )


def _reaches_into_a_gap(
    current: CircleMembership | None, joined_at: dt.datetime, now: dt.datetime
) -> bool:
    """Whether ``joined_at`` starts the open interval earlier than it would otherwise.

    Asked only of an organisation that has left the circle before, whose every
    earlier interval ended at or before the open one's start (or ``now``, for
    one about to be opened). Anything earlier than that start is the gap.
    """
    start_otherwise = now if current is None else current.joined_at
    return joined_at < start_otherwise


async def _refuse_starts_in_a_gap(
    session: AsyncSession,
    *,
    circle_id: uuid.UUID,
    existing: dict[uuid.UUID, CircleMembership],
    organisations: list[Organization],
    joined_at: dt.datetime,
    now: dt.datetime,
) -> None:
    """Refuse a start moved earlier for an organisation that has left this circle before.

    The exclusion constraint refuses only an overlap, so a start moved back to
    the instant an earlier interval ended passed it and handed over the gap --
    including what a "new interval" reconnection deliberately withheld from a
    quarantined member. Nothing records why an interval closed (a removal and a
    quarantine both write ``operator``), so every gap is refused: the earlier
    interval's content is kept whatever happens, and only the gap is lost.
    """
    left_before = await _orgs_that_have_left(session, circle_id, [org.id for org in organisations])
    refused = sorted(
        org.slug
        for org in organisations
        if org.id in left_before and _reaches_into_a_gap(existing.get(org.id), joined_at, now)
    )
    if refused:
        msg = (
            "a membership start cannot move earlier for an organisation that has left "
            f"this circle before; that would hand over the gap: {', '.join(refused)}"
        )
        raise MembershipStartRefusedError(msg)


async def _locked_for_share(
    session: AsyncSession, organisations: list[Organization]
) -> list[Organization]:
    """The same organisations, re-read under a shared row lock."""
    rows = await session.execute(
        select(Organization)
        .where(Organization.id.in_([org.id for org in organisations]))
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    return list(rows.scalars().all())


async def _lock_circle(session: AsyncSession, circle_id: uuid.UUID) -> None:
    """Serialise every membership change to one circle.

    Add, remove and reconcile each read the open intervals and then write. Run
    side by side they interleaved: an add reported "already belonged" for a
    member just removed, a joined_at repair landed on an interval just closed,
    and two reconciles inserted the same rule row, the second failing as a 500.
    """
    await session.execute(select(Circle.id).where(Circle.id == circle_id).with_for_update())


async def add_circle_members(
    session: AsyncSession,
    ctx: AuthContext,
    *,
    circle: Circle,
    organisations: list[Organization],
    role: CircleRole | None,
    joined_at: dt.datetime | None,
    now: dt.datetime,
) -> list[uuid.UUID]:
    """Open a membership interval for each organisation not already in the circle.

    ``role`` is the role every added organisation joins with; ``None`` gives
    each its type's default (``default_circle_role``), so a pasted roster of
    banks and one vendor contributes and reads as each should.

    Returns the identifiers actually added. Already-a-member is not an error:
    re-running a roster is a normal thing for an operator to do, and failing the
    whole batch on the one firm already present would train them to apply
    rosters one at a time.

    ``joined_at`` is the audited repair for an administrative mistake: it sets
    the start of the *open* interval, for new members and existing ones alike.
    It used to be ignored for an organisation already present -- the skip ran
    first -- so the one repair the docs described could not reach the case it
    existed for. Backdating grants access to content shared before the row was
    written, which is why it is recorded. For an organisation that has left the
    circle before, a start may not move earlier at all: the exclusion
    constraint refuses only an overlap with the earlier interval, and the gap
    between the two is what a removal or a quarantine withheld.

    Refused for a quarantined organisation: a membership opened during the
    quarantine lies wholly inside the gap a "new interval" reconnection must
    withhold. Refused for a future ``joined_at``, which grants nothing until
    then and cannot be closed before it starts.
    """
    _refuse_unsafe_additions(organisations, joined_at, now)
    await _lock_circle(session, circle.id)
    # Again on rows share-locked now: the statuses above were read before the
    # lock, and an offboarding committing in between would otherwise leave an
    # offboarded firm with an open interval nothing ever closes.
    _refuse_unsafe_additions(await _locked_for_share(session, organisations), joined_at, now)
    existing = await _open_memberships(session, circle.id)
    if joined_at is not None:
        await _refuse_starts_in_a_gap(
            session,
            circle_id=circle.id,
            existing=existing,
            organisations=organisations,
            joined_at=joined_at,
            now=now,
        )

    newcomers = [org for org in organisations if org.id not in existing]
    roles = _open_memberships_for(session, circle, newcomers, role=role, joined_at=joined_at or now)
    repaired: list[uuid.UUID] = []
    replaced: dict[str, str] = {}
    if joined_at is not None:
        repaired, replaced = _repair_open_starts(existing, organisations, joined_at=joined_at)
    if newcomers or repaired:
        await record(
            session,
            action=AuditAction.CIRCLE_MEMBER_ADDED,
            ctx=ctx,
            resource_type="circle",
            resource_id=str(circle.id),
            details={
                "org_ids": [str(org.id) for org in newcomers],
                "joined_at_repaired": [str(org_id) for org_id in repaired],
                "joined_at_replaced": replaced,
                "roles": roles,
                "backdated_to": joined_at.isoformat() if joined_at else None,
            },
        )

    return [org.id for org in newcomers]


def _open_memberships_for(
    session: AsyncSession,
    circle: Circle,
    newcomers: list[Organization],
    *,
    role: CircleRole | None,
    joined_at: dt.datetime,
) -> dict[str, str]:
    """Add an open interval for each newcomer. The role each joined with, by org id."""
    roles: dict[str, str] = {}
    for org in newcomers:
        joins_as = role if role is not None else default_circle_role(org.org_type)
        session.add(
            CircleMembership(circle_id=circle.id, org_id=org.id, role=joins_as, joined_at=joined_at)
        )
        roles[str(org.id)] = joins_as.value
    return roles


def _repair_open_starts(
    existing: dict[uuid.UUID, CircleMembership],
    organisations: list[Organization],
    *,
    joined_at: dt.datetime,
) -> tuple[list[uuid.UUID], dict[str, str]]:
    """Move each present member's open start to ``joined_at``. Those moved, and what each replaced.

    What each repair replaced is returned because the audit row is the only
    record of the start an organisation had: recording only the new one would
    lose the access it was granted or denied before (review L2-P5).
    """
    repaired: list[uuid.UUID] = []
    replaced: dict[str, str] = {}
    for org in organisations:
        current = existing.get(org.id)
        if current is None or current.joined_at == joined_at:
            continue
        replaced[str(org.id)] = current.joined_at.astimezone(dt.UTC).isoformat()
        current.joined_at = joined_at
        repaired.append(org.id)
    return repaired, replaced


#: Who closed a membership interval by hand. (``rule`` is reconciliation's own.)
MembershipEnd = Literal["operator", "offboarding"]


async def remove_circle_member(
    session: AsyncSession,
    ctx: AuthContext,
    *,
    circle_id: uuid.UUID,
    org_id: uuid.UUID,
    now: dt.datetime,
    via: str,
    ended_by: MembershipEnd,
) -> bool:
    """Close an organisation's open membership interval. Returns whether one was open.

    Closed, never deleted. Content they collected is theirs and their receipts
    outlive the membership; if they rejoin, the new interval starts then, so the
    gap stays unreadable while the earlier interval's content does not vanish.
    ``ended_by`` says whose act closed it: an operator's, which the rule will
    not undo, or the organisation's offboarding.
    """
    await _lock_circle(session, circle_id)
    membership = (
        await session.execute(
            select(CircleMembership)
            .where(
                CircleMembership.circle_id == circle_id,
                CircleMembership.org_id == org_id,
                CircleMembership.left_at.is_(None),
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if membership is None:
        return False

    membership.left_at = now
    membership.ended_by = ended_by
    await record(
        session,
        action=AuditAction.CIRCLE_MEMBER_REMOVED,
        ctx=ctx,
        resource_type="circle",
        resource_id=str(circle_id),
        details={"org_id": str(org_id), "via": via},
    )
    return True


def _eligible_rule_types(circle: Circle) -> list[str]:
    """The rule's types, intersected with the ones a rule may ever admit.

    The request model and a database check already refuse anything else; this
    is the guard at the point of use, so a row that predates both cannot hand
    the ISAC's own organisation -- or anyone added by name only -- a circle.
    """
    eligible = {org_type.value for org_type in RULE_ELIGIBLE_ORG_TYPES}
    return sorted(set(circle.auto_member_org_types) & eligible)


async def _orgs_matching_rule(session: AsyncSession, circle: Circle) -> set[uuid.UUID]:
    """Active organisations of the rule's types: the ones a rule may add."""
    return set(
        (
            await session.execute(
                select(Organization.id)
                .where(
                    Organization.org_type.in_(_eligible_rule_types(circle)),
                    # A pending enrolment has not been accepted, and a suspended
                    # or quarantined one is switched off; a rule hands none of
                    # them a circle. That is about *adding* only -- see below.
                    Organization.status == OrgStatus.ACTIVE,
                )
                # Shared row locks, so an offboarding or quarantine committing
                # meanwhile is waited for and its status read: without them a
                # rule opened an interval for a firm offboarded a moment before.
                .with_for_update(read=True)
            )
        )
        .scalars()
        .all()
    )


async def _org_types(session: AsyncSession, org_ids: list[uuid.UUID]) -> dict[uuid.UUID, OrgType]:
    if not org_ids:
        return {}
    rows = await session.execute(
        select(Organization.id, Organization.org_type).where(Organization.id.in_(org_ids))
    )
    return {org_id: OrgType(org_type) for org_id, org_type in rows.all()}


async def _orgs_of_rule_type(session: AsyncSession, circle: Circle) -> set[uuid.UUID]:
    """Every organisation of the rule's types, whatever its status."""
    return set(
        (
            await session.execute(
                select(Organization.id).where(
                    Organization.org_type.in_(_eligible_rule_types(circle))
                )
            )
        )
        .scalars()
        .all()
    )


async def _orgs_removed_by_operator(session: AsyncSession, circle: Circle) -> set[uuid.UUID]:
    """Organisations whose most recent interval an operator closed."""
    latest = (
        select(
            CircleMembership.org_id,
            func.max(CircleMembership.joined_at).label("joined_at"),
        )
        .where(CircleMembership.circle_id == circle.id)
        .group_by(CircleMembership.org_id)
        .subquery()
    )
    return set(
        (
            await session.execute(
                select(CircleMembership.org_id)
                .join(
                    latest,
                    (latest.c.org_id == CircleMembership.org_id)
                    & (latest.c.joined_at == CircleMembership.joined_at),
                )
                .where(
                    CircleMembership.circle_id == circle.id,
                    CircleMembership.ended_by == "operator",
                )
            )
        )
        .scalars()
        .all()
    )


async def reconcile_circle(
    session: AsyncSession,
    ctx: AuthContext | None,
    *,
    circle: Circle,
    now: dt.datetime | None = None,
) -> ReconcileResult:
    """Bring a circle's rule-managed membership in line with its rule.

    Opens an interval for every active organisation the rule matches that has
    none open and that an operator has not removed; closes rule-managed
    intervals whose organisation's *type* no longer matches. Hand-added
    intervals are left alone in both directions -- see the module docstring.

    Status is deliberately not a reason to close. Closing on suspension (as
    this did) meant reactivation opened a fresh interval at reactivation time,
    and visibility then started there: years of the circle's history gone from
    a member's feed after a lapsed renewal, with no warning. A suspended or
    quarantined organisation is refused on every request already; its
    membership interval has nothing to add to that.

    Does not commit. The caller owns the transaction.
    """
    await _lock_circle(session, circle.id)
    if not circle.auto_member_org_types:
        return ReconcileResult()
    # The database's clock, read under the circle's lock; ``now`` is injectable
    # for tests only. See the module docstring.
    now = now or await database_now(session)

    open_rows = await _open_memberships(session, circle.id)
    excluded = await _orgs_removed_by_operator(session, circle)
    eligible = await _orgs_matching_rule(session, circle)

    added = sorted(eligible - set(open_rows) - excluded, key=str)
    await _open_rule_memberships(session, circle, added, now=now)
    of_type = await _orgs_of_rule_type(session, circle)
    removed = _close_rule_memberships(open_rows, of_type, now=now)

    result = ReconcileResult(added=tuple(added), removed=tuple(removed))
    if result.changed:
        await record(
            session,
            action=AuditAction.CIRCLE_MEMBER_ADDED if added else AuditAction.CIRCLE_MEMBER_REMOVED,
            ctx=ctx,
            actor_type="system" if ctx is None else None,
            resource_type="circle",
            resource_id=str(circle.id),
            details={
                "reason": "auto_member_rule",
                "org_types": list(circle.auto_member_org_types),
                "added": [str(i) for i in added],
                "removed": [str(i) for i in removed],
            },
        )
    return result


async def _open_rule_memberships(
    session: AsyncSession, circle: Circle, org_ids: list[uuid.UUID], *, now: dt.datetime
) -> None:
    types = await _org_types(session, org_ids)
    for org_id in org_ids:
        session.add(
            CircleMembership(
                circle_id=circle.id,
                org_id=org_id,
                role=default_circle_role(types[org_id]),
                managed_by_rule=True,
                joined_at=now,
            )
        )


def _close_rule_memberships(
    open_rows: dict[uuid.UUID, CircleMembership], of_type: set[uuid.UUID], *, now: dt.datetime
) -> list[uuid.UUID]:
    """Close each rule-managed interval whose organisation's type left the rule. Those closed."""
    removed = sorted(
        (
            org_id
            for org_id, row in open_rows.items()
            if row.managed_by_rule and org_id not in of_type
        ),
        key=str,
    )
    for org_id in removed:
        open_rows[org_id].left_at = now
        open_rows[org_id].ended_by = "rule"
    return removed


async def reconcile_circles_for_org(
    session: AsyncSession, ctx: AuthContext | None, *, organisation: Organization
) -> list[uuid.UUID]:
    """Reconcile every rule-bearing circle after an organisation changes.

    Called when an organisation is enrolled, activated, or suspended -- the three
    events that change whether a rule matches it. Returns the circles whose
    membership moved, for the audit detail of whatever triggered it.
    """
    circles = (
        (
            await session.execute(
                select(Circle)
                .where(
                    Circle.is_active.is_(True),
                    # cardinality(), not `!= []`: an empty ARRAY[] literal has no
                    # inferable element type, so SQLAlchemy emits an untyped
                    # `ARRAY[]` that Postgres cannot compare and the filter
                    # silently matches nothing.
                    func.cardinality(Circle.auto_member_org_types) > 0,
                )
                # Ascending id, the order offboarding locks circles in (after
                # the organisation, as here). Two transactions taking the same
                # circle locks in different orders can deadlock (review L2-P4).
                .order_by(Circle.id)
            )
        )
        .scalars()
        .all()
    )

    touched: list[uuid.UUID] = []
    for circle in circles:
        # Reconciles the whole circle rather than just this organisation. It is
        # the same query either way, and it means any drift from a rule change
        # that was never reconciled is repaired the next time anything happens.
        result = await reconcile_circle(session, ctx, circle=circle)
        if result.changed:
            touched.append(circle.id)

    del organisation  # the trigger, not an input: the rule is evaluated over all
    return touched


async def set_taxii_inbox(
    session: AsyncSession, ctx: AuthContext, circle_id: uuid.UUID, *, enabled: bool
) -> bool:
    """Open or close a circle's TAXII inbox; ``False`` if there is no such circle. Does not commit.

    The inbox's door is the circle's collection's ``can_write``, which the
    TAXII POST and the collection resource already read. Every collection is
    created closed, and this is the one writer, for the API and the portal
    alike (Mike, Q19). Opening it lets the circle's contributors POST; each
    POST is still a ``submitted`` submission for review, under the AI gate,
    the disclosure split and the per-organisation allowance (SF-69). The
    caller's authority is checked by the caller: an editor's.
    """
    collection = await session.scalar(
        select(TaxiiCollection)
        # The circle's one active collection: a retired one serves nothing,
        # and its replacement is created closed, like every collection.
        .where(TaxiiCollection.circle_id == circle_id, TaxiiCollection.is_active.is_(True))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if collection is None:
        return False
    previous = collection.can_write
    collection.can_write = enabled
    await record(
        session,
        action=AuditAction.CIRCLE_TAXII_INBOX_SET,
        ctx=ctx,
        resource_type="circle",
        resource_id=str(circle_id),
        details={"enabled": enabled, "previous": previous},
    )
    return True


async def circles_listed_for(session: AsyncSession, ctx: AuthContext) -> list[Circle]:
    """Every circle for ISAC staff; for a member, only those it belongs to. By slug.

    A member must not be able to enumerate the instance's full circle structure:
    which communities exist, and who is convening around what, is itself
    sensitive.
    """
    query = select(Circle).order_by(Circle.slug)
    if not is_isac_staff(ctx):
        query = query.where(Circle.id.in_(ctx.circle_ids))
    return list((await session.execute(query)).scalars().all())


async def open_member_counts(session: AsyncSession) -> dict[uuid.UUID, int]:
    """How many open membership intervals each circle has; absent means none."""
    rows = await session.execute(
        select(CircleMembership.circle_id, func.count().label("total"))
        .where(CircleMembership.left_at.is_(None))
        .group_by(CircleMembership.circle_id)
    )
    return {row.circle_id: row.total for row in rows.all()}


async def open_members_of(
    session: AsyncSession, circle_id: uuid.UUID
) -> list[tuple[CircleMembership, Organization]]:
    """The circle's open memberships with their organisations, by organisation slug."""
    rows = await session.execute(
        select(CircleMembership, Organization)
        .join(Organization, Organization.id == CircleMembership.org_id)
        .where(CircleMembership.circle_id == circle_id, CircleMembership.left_at.is_(None))
        .order_by(Organization.slug)
    )
    return [(membership, organisation) for membership, organisation in rows.all()]


async def taxii_inbox_open(session: AsyncSession, circle_id: uuid.UUID) -> bool:
    """Whether the circle's active TAXII collection accepts writes."""
    can_write = await session.scalar(
        select(TaxiiCollection.can_write).where(
            TaxiiCollection.circle_id == circle_id, TaxiiCollection.is_active.is_(True)
        )
    )
    return bool(can_write)


async def active_circles(session: AsyncSession) -> list[Circle]:
    """Every active circle, by name: where an editor may distribute."""
    return list(
        (
            await session.execute(
                select(Circle).where(Circle.is_active.is_(True)).order_by(Circle.name)
            )
        )
        .scalars()
        .all()
    )
