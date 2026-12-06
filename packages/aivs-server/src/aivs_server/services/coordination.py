"""Coordinated embargoes: the vendor says it is ready, an editor releases (Q53, R47).

A coordinated embargo is a timer with a party. An editor distributing a
pre-disclosure finding names the vendor whose fix the release waits for, and
a backstop date: the release time on the distribution rows, which the clock
honours like any timer if nobody acts. The default backstop is the instance's
(``InstanceControl.coordinated_backstop_days``, 30 days unless a system admin
changes it).

**The vendor signals; it never releases.** Only an ISAC editor distributes
(a tenet, and every route to visibility checks it). A vendor's certificate able
to publish into circles would be the first machine that could. So the vendor's
one act is to record that it is ready: the row says when, the audit trail says
who, and the editors see it on the instance status page. An editor then
releases through early release, which re-checks the content rules
(``services.embargo``).

**Only the named vendor, and only while it waits.** Every embargo that does not
name the caller's organisation, or has already been released, is the same
"not found" to it: what it learns is limited to the embargoes an editor made it
a party to.

The content rules hold a coordinated embargo exactly as they hold a timer:
the sweeper re-checks it on every pass and holds one that no longer passes
(``services.embargo``). A hold makes it manual and keeps the vendor, so the
vendor can still say it is ready and an editor's extension restores it.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from dataclasses import dataclass
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aivs_schemas.enums import EmbargoStatus, OrgStatus, OrgType
from aivs_server.audit.log import AuditAction, record
from aivs_server.auth.context import AuthContext
from aivs_server.db.models import Embargo, InstanceControl, Organization

__all__ = [
    "BACKSTOP_DAYS_RANGE",
    "DEFAULT_BACKSTOP_DAYS",
    "NOT_AWAITING_YOU",
    "AwaitingVendor",
    "CoordinationError",
    "backstop_days",
    "coordinated_backstop",
    "coordinating_vendors",
    "embargoes_awaiting",
    "record_vendor_ready",
    "require_coordinating_vendor",
    "set_backstop_days",
]

logger = logging.getLogger(__name__)

#: Q53: the usual coordinated-disclosure deadline is 90 days; Mike chose 30 as
#: the default, adjustable by a system admin.
DEFAULT_BACKSTOP_DAYS: Final[int] = 30
#: Held in the database too (``ck_instance_controls_coordinated_backstop_in_range``).
BACKSTOP_DAYS_RANGE: Final[range] = range(1, 366)

#: One answer for an embargo that does not exist, names another vendor, or has
#: been released: any difference tells a vendor about embargoes it is no party to.
NOT_AWAITING_YOU: Final[str] = "no coordinated embargo with this id is waiting for you"

#: Statuses of an embargo whose content members cannot yet read.
_UNRELEASED: Final[tuple[EmbargoStatus, ...]] = (EmbargoStatus.PENDING, EmbargoStatus.EXTENDED)


class CoordinationError(ValueError):
    """A coordinated-embargo request was refused for a reason the caller can act on."""


@dataclass(frozen=True)
class AwaitingVendor:
    """One embargo waiting for the calling vendor: what it may know of it."""

    submission_id: uuid.UUID
    backstop: dt.datetime | None
    vendor_ready_at: dt.datetime | None


async def backstop_days(session: AsyncSession) -> int:
    """The instance's default backstop, in days."""
    days = await session.scalar(
        select(InstanceControl.coordinated_backstop_days).where(InstanceControl.id == 1)
    )
    return DEFAULT_BACKSTOP_DAYS if days is None else days


async def coordinated_backstop(session: AsyncSession, now: dt.datetime) -> dt.datetime:
    """When a coordinated embargo distributed at ``now`` releases if nobody acts."""
    return now + dt.timedelta(days=await backstop_days(session))


async def set_backstop_days(session: AsyncSession, ctx: AuthContext, *, days: int) -> None:
    """Change the instance's default backstop. Does not commit.

    Applies to embargoes distributed from now on; one already set keeps its
    date, which members' circles and the vendor were told.
    """
    if days not in BACKSTOP_DAYS_RANGE:
        msg = f"the backstop must be between 1 and {BACKSTOP_DAYS_RANGE[-1]} days"
        raise CoordinationError(msg)
    row = await session.scalar(
        select(InstanceControl).where(InstanceControl.id == 1).with_for_update()
    )
    if row is None:
        row = InstanceControl(id=1, distribution_paused=False)
        session.add(row)
    previous = row.coordinated_backstop_days or DEFAULT_BACKSTOP_DAYS
    row.coordinated_backstop_days = days
    await record(
        session,
        action=AuditAction.COORDINATED_BACKSTOP_CHANGED,
        ctx=ctx,
        resource_type="instance",
        resource_id="coordinated_backstop_days",
        details={"from": previous, "to": days},
    )


async def require_coordinating_vendor(session: AsyncSession, vendor_org_id: uuid.UUID) -> None:
    """Refuse a coordinating party that is not an active vendor organisation.

    An editor's choice, so the refusal may name what is wrong: editors see every
    organisation already.
    """
    vendor = await session.get(Organization, vendor_org_id)
    if vendor is None or vendor.org_type is not OrgType.VENDOR:
        msg = "a coordinated embargo names a vendor organisation as its party"
        raise CoordinationError(msg)
    if vendor.status is not OrgStatus.ACTIVE:
        msg = "the coordinating vendor is not active, so it could not say it is ready"
        raise CoordinationError(msg)


async def embargoes_awaiting(session: AsyncSession, ctx: AuthContext) -> list[AwaitingVendor]:
    """The unreleased embargoes naming the caller's organisation as their vendor."""
    rows = await session.execute(
        select(Embargo.submission_id, Embargo.release_at, Embargo.vendor_ready_at)
        .where(Embargo.vendor_org_id == ctx.org_id, Embargo.status.in_(_UNRELEASED))
        .order_by(Embargo.release_at.asc().nulls_last(), Embargo.submission_id)
    )
    return [
        AwaitingVendor(submission_id=sid, backstop=backstop, vendor_ready_at=ready)
        for sid, backstop, ready in rows.all()
    ]


async def record_vendor_ready(
    session: AsyncSession, ctx: AuthContext, *, submission_id: uuid.UUID, now: dt.datetime
) -> Embargo | None:
    """Record that the caller's organisation, the named vendor, is ready to publish.

    ``None`` when no unreleased embargo on ``submission_id`` names the caller:
    the route answers that with :data:`NOT_AWAITING_YOU`. Saying it twice keeps
    the first time, which is when the editors were told. Does not commit;
    releases nothing.
    """
    embargo = await session.scalar(
        select(Embargo)
        .where(
            Embargo.submission_id == submission_id,
            Embargo.vendor_org_id == ctx.org_id,
            Embargo.status.in_(_UNRELEASED),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if embargo is None or embargo.vendor_ready_at is not None:
        return embargo
    embargo.vendor_ready_at = now
    await record(
        session,
        action=AuditAction.EMBARGO_VENDOR_READY,
        ctx=ctx,
        resource_type="submission",
        resource_id=str(submission_id),
        details={
            "vendor_ready_at": now.isoformat(),
            "backstop": embargo.release_at.isoformat() if embargo.release_at else None,
        },
    )
    # A decision, for whoever is on call: the editors act on this.
    logger.warning(
        "coordinated embargo: the vendor is ready to publish; an editor decides the release",
        extra={"submission_id": str(submission_id)},
    )
    return embargo


async def coordinating_vendors(session: AsyncSession) -> list[Organization]:
    """The organisations an editor may name as a coordinated embargo's vendor, by name.

    The same two conditions ``require_coordinating_vendor`` refuses on, so the
    form offers nothing the distribution would then refuse.
    """
    return list(
        (
            await session.execute(
                select(Organization)
                .where(
                    Organization.org_type == OrgType.VENDOR,
                    Organization.status == OrgStatus.ACTIVE,
                )
                .order_by(Organization.name)
            )
        )
        .scalars()
        .all()
    )
