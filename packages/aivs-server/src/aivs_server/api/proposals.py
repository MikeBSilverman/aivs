"""Proposals: suggest values for an object you can read; its owner decides (SF-103).

Every answer about a proposal or a target the caller may not see is one 404,
whatever the reason (SF-47). Rules live in ``services.proposals``; this
module turns its refusals into statuses.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from aivs_schemas.enums import ProposalOutcome, SubmissionSource
from aivs_server.auth.deps import AttributionKeyDep, AuthenticatedContext, SessionDep
from aivs_server.db.clock import database_now
from aivs_server.services import proposals
from aivs_server.services.proposals import (
    ProposalNotFoundError,
    ProposalRefusedError,
    ProposalStaleError,
    ProposalView,
)

__all__ = ["router"]

router = APIRouter(prefix="/api/v1/proposals", tags=["proposals"])

_NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found")

StixId = Annotated[str, Field(pattern=r"^[a-z0-9-]{1,60}--[0-9a-f-]{36}$", max_length=100)]
Path = Annotated[str, Field(min_length=1, max_length=100)]


class ProposalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: StixId
    #: ``{path: value}``; the allow-list and each value are checked against the
    #: target by the service, which knows its type.
    changes: Annotated[dict[Path, Any], Field(min_length=1, max_length=proposals.MAX_CHANGES)]
    #: Unticked asks for nothing, which is anonymous for a member (SF-85).
    credit: bool = False


class ProposalOut(BaseModel):
    id: uuid.UUID
    target_stix_id: str
    target_modified: dt.datetime
    changes: dict[str, Any]
    outcome: ProposalOutcome
    source: SubmissionSource
    created_at: dt.datetime
    decided_at: dt.datetime | None
    proposer_org_id: uuid.UUID | None
    accepted_submission_id: uuid.UUID | None
    decides: bool


class CreatedOut(BaseModel):
    id: uuid.UUID


class AcceptedOut(BaseModel):
    #: The owner's draft new version, to review and submit as any draft.
    submission_id: uuid.UUID


def _out(view: ProposalView) -> ProposalOut:
    return ProposalOut.model_validate(view, from_attributes=True)


def _refused(exc: Exception) -> HTTPException:
    """To a caller who may see the proposal: the reason names nothing it could not read."""
    if isinstance(exc, ProposalStaleError):
        return HTTPException(status.HTTP_409_CONFLICT, detail=str(exc))
    return HTTPException(status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("", status_code=status.HTTP_201_CREATED, response_model=CreatedOut)
async def file_proposal(
    payload: ProposalIn, ctx: AuthenticatedContext, session: SessionDep, key: AttributionKeyDep
) -> CreatedOut:
    """Propose values for an object distributed to you. Only its owner sees it, and the ISAC."""
    try:
        proposal_id = await proposals.file_proposal(
            session,
            ctx,
            target_stix_id=payload.target,
            changes=payload.changes,
            credit=payload.credit,
            key=key,
            now=await database_now(session),
        )
        await session.commit()
    except ProposalNotFoundError:
        raise _NOT_FOUND from None
    except ProposalRefusedError as exc:
        raise _refused(exc) from exc
    return CreatedOut(id=proposal_id)


@router.get("", response_model=list[ProposalOut])
async def list_proposals(
    ctx: AuthenticatedContext, session: SessionDep, key: AttributionKeyDep
) -> list[ProposalOut]:
    """Your own proposals, and those made for your objects."""
    return [_out(view) for view in await proposals.list_proposals(session, ctx, key=key)]


@router.get("/{proposal_id}", response_model=ProposalOut)
async def read_proposal(
    proposal_id: uuid.UUID, ctx: AuthenticatedContext, session: SessionDep, key: AttributionKeyDep
) -> ProposalOut:
    try:
        return _out(await proposals.read_proposal(session, ctx, proposal_id, key=key))
    except ProposalNotFoundError:
        raise _NOT_FOUND from None


@router.post(
    "/{proposal_id}/accept", status_code=status.HTTP_201_CREATED, response_model=AcceptedOut
)
async def accept_proposal(
    proposal_id: uuid.UUID, ctx: AuthenticatedContext, session: SessionDep, key: AttributionKeyDep
) -> AcceptedOut:
    """File your object's next version with the proposed values, as a draft for review."""
    try:
        submission_id = await proposals.accept_proposal(
            session, ctx, proposal_id, key=key, now=await database_now(session)
        )
        await session.commit()
    except ProposalNotFoundError:
        raise _NOT_FOUND from None
    except (ProposalRefusedError, ProposalStaleError) as exc:
        raise _refused(exc) from exc
    return AcceptedOut(submission_id=submission_id)


@router.post("/{proposal_id}/decline", status_code=status.HTTP_204_NO_CONTENT)
async def decline_proposal(
    proposal_id: uuid.UUID, ctx: AuthenticatedContext, session: SessionDep, key: AttributionKeyDep
) -> None:
    try:
        await proposals.decline_proposal(
            session, ctx, proposal_id, key=key, now=await database_now(session)
        )
        await session.commit()
    except ProposalNotFoundError:
        raise _NOT_FOUND from None
    except ProposalRefusedError as exc:
        raise _refused(exc) from exc


@router.post("/{proposal_id}/withdraw", status_code=status.HTTP_204_NO_CONTENT)
async def withdraw_proposal(
    proposal_id: uuid.UUID, ctx: AuthenticatedContext, session: SessionDep, key: AttributionKeyDep
) -> None:
    try:
        await proposals.withdraw_proposal(
            session, ctx, proposal_id, key=key, now=await database_now(session)
        )
        await session.commit()
    except ProposalNotFoundError:
        raise _NOT_FOUND from None
    except ProposalRefusedError as exc:
        raise _refused(exc) from exc
