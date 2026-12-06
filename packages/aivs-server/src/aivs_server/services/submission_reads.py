"""What the submission lists and the detail screen read, for the API and the portal.

Both doors present the same submissions, so the queries behind them live here
once rather than in each router. Each function reads on the session it is
given: the member login's row-level security still decides which rows a
member's session returns, and the filters here are the rules a member is told
about (its own filings, under its certificate's TLP ceiling) on top of it.

Which organisation filed what is read staff side, by
``attribution.submissions_filed_by``; nothing here selects the filer.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from aivs_schemas.enums import SubmissionState
from aivs_server.auth.context import AuthContext
from aivs_server.auth.policy import can_review_submissions, tlp_ceiling_clause
from aivs_server.db.models import StixObject, Submission
from aivs_server.services.attribution import submissions_filed_by
from aivs_server.services.proxy_filing import awaiting_confirmation

__all__ = [
    "awaiting_review_count",
    "object_count",
    "object_raws",
    "own_filings",
    "own_filings_count",
    "proxy_filings_to_confirm",
    "stix_ids_of",
    "submissions_listed_for",
]


async def submissions_listed_for(
    session: AsyncSession, ctx: AuthContext, *, state: SubmissionState | None, limit: int
) -> Sequence[Submission]:
    """The API's list, newest first: every submission to a reviewer, a member's own otherwise.

    The hosting ISAC sees them all because that is what lets it work a
    validation queue.
    """
    query = select(Submission).order_by(Submission.created_at.desc()).limit(limit)
    if not can_review_submissions(ctx):
        query = query.where(Submission.id.in_(await submissions_filed_by(ctx.org_id)))
    if state is not None:
        query = query.where(Submission.state == state)
    return (await session.execute(query)).scalars().all()


async def own_filings(
    session: AsyncSession, ctx: AuthContext, *, limit: int
) -> Sequence[Submission]:
    """The portal's list: what the caller's firm filed, under its TLP ceiling, newest first."""
    return (
        (
            await session.execute(
                select(Submission)
                .where(
                    Submission.id.in_(await submissions_filed_by(ctx.org_id)),
                    tlp_ceiling_clause(ctx),
                )
                .order_by(Submission.created_at.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )


async def own_filings_count(session: AsyncSession, ctx: AuthContext) -> int:
    """How many of the portal's list there are, under the same ceiling."""
    count = await session.scalar(
        select(func.count())
        .select_from(Submission)
        .where(Submission.id.in_(await submissions_filed_by(ctx.org_id)), tlp_ceiling_clause(ctx))
    )
    return count or 0


async def awaiting_review_count(session: AsyncSession) -> int:
    """Submissions filed and not yet decided: the review queue's length, for a reviewer."""
    count = await session.scalar(
        select(func.count())
        .select_from(Submission)
        .where(Submission.state == SubmissionState.SUBMITTED)
    )
    return count or 0


async def proxy_filings_to_confirm(
    session: AsyncSession, ctx: AuthContext, now: dt.datetime
) -> list[Submission]:
    """Filings the ISAC made in this firm's name that still wait for it (SF-68), soonest due first.

    A proxy filing is marked by ``filed_on_behalf``. Its deadline is not the
    marker: a filing whose window is unlimited has none, and still waits.
    """
    rows = await session.execute(
        select(Submission)
        .where(
            Submission.id.in_(await submissions_filed_by(ctx.org_id)),
            Submission.filed_on_behalf.is_(True),
            Submission.proxy_confirmed_at.is_(None),
            Submission.state != SubmissionState.WITHDRAWN,
        )
        .order_by(Submission.proxy_confirm_by.asc().nulls_last(), Submission.created_at)
    )
    return [item for item in rows.scalars() if awaiting_confirmation(item, now)]


async def stix_ids_of(session: AsyncSession, submission_id: uuid.UUID) -> list[str]:
    """The STIX ids a submission carries, sorted."""
    return list(
        (
            await session.execute(
                select(StixObject.stix_id)
                .where(StixObject.submission_id == submission_id)
                .order_by(StixObject.stix_id)
            )
        )
        .scalars()
        .all()
    )


async def object_count(session: AsyncSession, submission_id: uuid.UUID) -> int:
    """How many objects a submission carries."""
    count = await session.scalar(
        select(func.count())
        .select_from(StixObject)
        .where(StixObject.submission_id == submission_id)
    )
    return count or 0


async def object_raws(session: AsyncSession, submission_id: uuid.UUID) -> list[dict[str, Any]]:
    """Each of a submission's objects as stored."""
    return list(
        (
            await session.execute(
                select(StixObject.raw).where(StixObject.submission_id == submission_id)
            )
        )
        .scalars()
        .all()
    )
