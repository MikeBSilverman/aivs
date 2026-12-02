"""Coordinated embargoes over the API: the vendor's signal, and the instance's backstop (Q53).

A vendor named on a coordinated embargo lists the embargoes waiting for it
and says, for each, that it is ready to publish. It never releases: an ISAC
editor does, through early release (``/submissions/{id}/embargo/release``).
Anything not waiting for the caller is the same 404, so a vendor learns of
no embargo it is not a party to (``services.coordination``).

The backstop a coordinated embargo gets when its editor gives no date is an
instance setting: editors read it, a system admin changes it.
"""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from aivs_server.auth.deps import AuthenticatedContext, SessionDep
from aivs_server.auth.policy import (
    can_read_coordinated_backstop,
    can_set_coordinated_backstop,
    can_speak_for_vendor,
    require,
)
from aivs_server.services.coordination import (
    BACKSTOP_DAYS_RANGE,
    NOT_AWAITING_YOU,
    CoordinationError,
    backstop_days,
    embargoes_awaiting,
    set_backstop_days,
)
from aivs_server.services.member_staff_writes import say_vendor_ready

__all__ = ["router"]

router = APIRouter(prefix="/api/v1", tags=["coordinated embargoes"])


class AwaitingVendorOut(BaseModel):
    """An embargo waiting for the calling vendor: its id, backstop, and the vendor's own signal."""

    submission_id: uuid.UUID
    #: When the clock releases it if nobody acts; ``None`` while an editor holds it.
    backstop: dt.datetime | None
    vendor_ready_at: dt.datetime | None


class BackstopOut(BaseModel):
    days: int


class BackstopIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    days: int = Field(ge=BACKSTOP_DAYS_RANGE[0], le=BACKSTOP_DAYS_RANGE[-1])


@router.get("/embargoes/awaiting-vendor", response_model=list[AwaitingVendorOut])
async def awaiting_vendor(
    ctx: AuthenticatedContext, session: SessionDep
) -> list[AwaitingVendorOut]:
    """The unreleased coordinated embargoes naming the caller's vendor firm."""
    require(can_speak_for_vendor(ctx), "coordination_requires_a_vendor")
    return [
        AwaitingVendorOut(
            submission_id=item.submission_id,
            backstop=item.backstop,
            vendor_ready_at=item.vendor_ready_at,
        )
        for item in await embargoes_awaiting(session, ctx)
    ]


@router.post("/embargoes/{submission_id}/vendor-ready", response_model=AwaitingVendorOut)
async def vendor_ready(
    submission_id: uuid.UUID, ctx: AuthenticatedContext, session: SessionDep
) -> AwaitingVendorOut:
    """Say the caller's vendor firm is ready to publish. Releases nothing.

    The role check comes first and does not depend on the id, so it is no
    oracle; after it, every embargo not waiting for the caller is one 404.
    """
    require(can_speak_for_vendor(ctx), "coordination_requires_a_vendor")
    if not await say_vendor_ready(session, ctx, submission_id=submission_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail=NOT_AWAITING_YOU)
    await session.commit()
    for item in await embargoes_awaiting(session, ctx):
        if item.submission_id == submission_id:
            return AwaitingVendorOut(
                submission_id=item.submission_id,
                backstop=item.backstop,
                vendor_ready_at=item.vendor_ready_at,
            )
    # Released between the signal and this read: no longer waiting for anyone.
    raise HTTPException(status.HTTP_404_NOT_FOUND, detail=NOT_AWAITING_YOU)


@router.get("/admin/instance/coordinated-backstop", response_model=BackstopOut)
async def read_backstop(ctx: AuthenticatedContext, session: SessionDep) -> BackstopOut:
    """The default backstop, in days, for a coordinated embargo given no date."""
    require(can_read_coordinated_backstop(ctx), "backstop_read_requires_isac_staff")
    return BackstopOut(days=await backstop_days(session))


@router.put("/admin/instance/coordinated-backstop", response_model=BackstopOut)
async def change_backstop(
    payload: BackstopIn, ctx: AuthenticatedContext, session: SessionDep
) -> BackstopOut:
    """Change the default backstop. A system admin only; embargoes already set keep theirs."""
    require(can_set_coordinated_backstop(ctx), "backstop_change_requires_system_admin")
    try:
        await set_backstop_days(session, ctx, days=payload.days)
        await session.commit()
    except CoordinationError as exc:
        await session.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return BackstopOut(days=payload.days)
