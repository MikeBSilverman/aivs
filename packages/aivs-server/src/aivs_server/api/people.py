"""A firm's people over the API: list, invite, deactivate (R21, L-P1).

A member firm's org admin manages its own firm's people, and the ISAC's
membership staff any member firm's (``policy.can_manage_people``). An
organisation the caller may not manage, and a person not in it, answer the
same 404 an unknown id does. The hosting ISAC's own staff are never invited
here; a system admin may only turn one off (``policy.can_deactivate_staff``).

An invitation returns an enrolment *code*, once. The person types it into the
portal's enrolment page with their firm's certificate, and sets their own
password and second factor there. It is a code to type rather than a link to
follow because a token in a URL is written to every proxy's access log and the
browser's history; a form body is not.
"""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field

from aivs_schemas.enums import OperatorRole, OrgType
from aivs_server.auth.deps import AuthenticatedContext, SessionDep
from aivs_server.auth.policy import can_manage_people
from aivs_server.db.models import Organization
from aivs_server.services.member_staff_reads import Person, people_of
from aivs_server.services.member_staff_writes import deactivate_person, invite_person
from aivs_server.services.operators import OperatorError, deactivate_staff

__all__ = ["router"]

router = APIRouter(prefix="/api/v1", tags=["people"])

_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found")


class InvitationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    #: Checked against the firm's recorded mail domains, which is also what
    #: makes it an address (``operators.invite_operator``).
    email: str = Field(min_length=3, max_length=320)
    display_name: str = Field(min_length=1, max_length=200)
    roles: list[OperatorRole] = Field(min_length=1, max_length=3)
    #: Required for an auditor, refused for anyone else.
    role_expires_at: dt.datetime | None = None


class InvitationOut(BaseModel):
    operator_id: uuid.UUID
    #: Give this to the person; it is shown once and kept only as a digest.
    enrolment_code: str
    enrol_at: str = "/portal/enrol"


class PersonOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    display_name: str
    roles: list[OperatorRole]
    is_active: bool
    enrolment_pending: bool
    role_expires_at: dt.datetime | None
    last_login_at: dt.datetime | None


@router.get("/orgs/{org_id}/people", response_model=list[PersonOut])
async def list_people(
    org_id: uuid.UUID, ctx: AuthenticatedContext, session: SessionDep
) -> list[Person]:
    """The organisation's people, for whoever may manage them; never a credential."""
    if not await _may_list(session, ctx, org_id):
        raise _NOT_FOUND
    return await people_of(session, ctx, org_id)


async def _may_list(session: SessionDep, ctx: AuthenticatedContext, org_id: uuid.UUID) -> bool:
    """Decided on the same predicate the writes use, read on the caller's own session."""
    organisation = await session.get(Organization, org_id)
    return organisation is not None and can_manage_people(ctx, organisation)


@router.post(
    "/orgs/{org_id}/people", status_code=status.HTTP_201_CREATED, response_model=InvitationOut
)
async def invite(
    org_id: uuid.UUID, payload: InvitationIn, ctx: AuthenticatedContext, session: SessionDep
) -> InvitationOut:
    """Invite a person to a member firm; 409 if the request cannot be met as asked."""
    try:
        invitation = await invite_person(
            session,
            ctx,
            org_id=org_id,
            email=payload.email,
            display_name=payload.display_name,
            roles=payload.roles,
            role_expires_at=payload.role_expires_at,
        )
    except OperatorError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    if invitation is None:
        raise _NOT_FOUND
    await session.commit()
    return InvitationOut(operator_id=invitation.operator_id, enrolment_code=invitation.token)


@router.post(
    "/orgs/{org_id}/people/{operator_id}/deactivate", status_code=status.HTTP_204_NO_CONTENT
)
async def deactivate(
    org_id: uuid.UUID, operator_id: uuid.UUID, ctx: AuthenticatedContext, session: SessionDep
) -> Response:
    """Turn a person off and end their sessions; 409 for the last system admin."""
    try:
        done = await _deactivate(session, ctx, org_id, operator_id)
    except OperatorError as exc:
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    if not done:
        raise _NOT_FOUND
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def _deactivate(
    session: SessionDep, ctx: AuthenticatedContext, org_id: uuid.UUID, operator_id: uuid.UUID
) -> bool:
    """A member firm's person through its managers; the ISAC's through a system admin."""
    if ctx.org_type is OrgType.ADMIN and ctx.org_id == org_id:
        return await deactivate_staff(session, ctx, operator_id)
    return await deactivate_person(session, ctx, org_id=org_id, operator_id=operator_id)
