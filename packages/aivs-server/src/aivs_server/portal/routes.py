"""The analyst portal.

Server-rendered HTML, no SPA, no build step. That is a security decision as much
as a delivery one: the Content-Security-Policy is ``default-src 'none'`` with
same-origin styles and scripts and no ``unsafe-inline``, which is only
achievable because nothing here needs to execute in the browser.

Every mutating route requires a CSRF token bound to the session, and every route
resolves the session against the client certificate on *this* request — so a
cookie replayed from outside the organisation's certificate-bearing path is
refused, and a revoked certificate ends the analyst's session on their next
click rather than at the end of its TTL.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse

from aivs_schemas.enums import (
    TLP,
    ReadingDepth,
    SubmissionState,
)
from aivs_server.auth.context import AuthContext
from aivs_server.auth.deps import (
    AttributionKeyDep,
    SessionDep,
    SettingsDep,
)
from aivs_server.auth.policy import (
    can_review_submissions,
    can_validate_in_bulk,
    holds_submitter_rights,
    readable_circle_grants,
    tlp_ceiling,
)
from aivs_server.db.clock import database_now
from aivs_server.db.models import (
    Organization,
)
from aivs_server.portal.shared import (
    base_context,
    current_session,
    operator_name,
    redirect_within_portal,
    render,
    require_csrf,
    set_notice,
    stamp,
    submission_row,
    tlp_label,
)
from aivs_server.services.bulk_validation import GroupMemberNotFoundError, validate_group
from aivs_server.services.isac_drafts import WaitingDraft, waiting_isac_drafts
from aivs_server.services.member_staff_reads import (
    own_default_depth,
)
from aivs_server.services.review_queue import ReviewGroup, queued_for_review
from aivs_server.services.sector_events import pinned_events
from aivs_server.services.submission_reads import (
    awaiting_review_count,
    own_filings,
    own_filings_count,
    proxy_filings_to_confirm,
)
from aivs_server.services.submissions import (
    SubmissionError,
)
from aivs_server.services.visible import recent_visible_objects, visible_submission_count

__all__ = ["router"]

router = APIRouter(prefix="/portal", tags=["portal"])


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, settings: SettingsDep, session: SessionDep) -> Response:
    """What this analyst's firm can see, and what it has filed."""
    ctx, _csrf_hash = await current_session(request, settings)
    # The database's clock, which date_added is stamped on: a replica running
    # fast would list embargoed content early (see db.clock).
    now = await database_now(session)
    circle_grants = readable_circle_grants(ctx)

    available = 0
    recent: list[dict[str, Any]] = []
    if circle_grants:
        rows = await recent_visible_objects(session, ctx, now, limit=10)
        recent = [
            {
                "date_added": stamp(row.date_added),
                "name": row.name or "(unnamed object)",
                # A vulnerability opens its page; other objects are read there.
                "page": row.stix_id if row.type == "vulnerability" else None,
                "tlp": str(row.tlp),
                "tlp_label": tlp_label(row.tlp),
            }
            for row in rows
        ]
        available = await visible_submission_count(session, ctx, now)

    ours = await own_filings_count(session, ctx)
    awaiting = await awaiting_review_count(session) if can_review_submissions(ctx) else 0

    organization = await session.get(Organization, ctx.org_id)
    context = base_context(request, settings, ctx, await operator_name(session, ctx), "dashboard")
    context.update(
        {
            "to_confirm": await _filed_for_you(session, ctx, now),
            "org_name": organization.name if organization else ctx.org_slug,
            "default_depth": await own_default_depth(session, ctx),
            # Through the visibility gatherer: an event on a record this
            # firm cannot see is absent, not refused.
            "pinned": await pinned_events(session, ctx, now=now),
            "depths": list(ReadingDepth),
            "stats": {
                "available": available,
                "ours": ours,
                "circles": len(circle_grants),
                "awaiting_review": awaiting,
            },
            "recent": recent,
        }
    )
    return render(request, "dashboard.html", context)


async def _filed_for_you(
    session: SessionDep, ctx: AuthContext, now: dt.datetime
) -> list[dict[str, Any]]:
    """Filings the ISAC made in this firm's name that still wait for someone here (SF-68).

    The webhook notice reaches only a member that registered one and
    subscribed to the event; this reaches whoever signs in.
    """
    return [
        {"id": str(item.id), "title": item.title, "confirm_by": stamp(item.proxy_confirm_by)}
        for item in await proxy_filings_to_confirm(session, ctx, now)
    ]


# ---------------------------------------------------------------------------
# Submissions
# ---------------------------------------------------------------------------
def _own_filings_subheading(ctx: AuthContext) -> str:
    """Say what the list leaves out, so a missing RED filing is not a mystery."""
    if tlp_ceiling(ctx) is TLP.RED:
        return "Everything your firm has filed."
    return (
        f"What your firm has filed up to {tlp_label(tlp_ceiling(ctx))}, and not under "
        "embargo. Sign in with your firm's certificate to see the rest."
    )


@router.get("/submissions", response_class=HTMLResponse)
async def list_submissions(
    request: Request, settings: SettingsDep, session: SessionDep
) -> Response:
    """Submissions filed by this analyst's organisation."""
    ctx, _csrf_hash = await current_session(request, settings)
    rows = await own_filings(session, ctx, limit=200)

    context = base_context(request, settings, ctx, await operator_name(session, ctx), "submissions")
    context.update(
        {
            "heading": "Your submissions",
            "subheading": _own_filings_subheading(ctx),
            "submissions": [submission_row(row) for row in rows],
            "empty_message": "Your firm has not filed anything yet.",
        }
    )
    return render(request, "submissions.html", context)


@router.get("/review", response_class=HTMLResponse)
async def review_queue(request: Request, settings: SettingsDep, session: SessionDep) -> Response:
    """The hosting ISAC's validation queue.

    This is the human checkpoint that keeps AIVS clear of the
    coordinated-disclosure consent problem, so it gets its own screen rather
    than being a filter on a list.
    """
    ctx, _csrf_hash = await current_session(request, settings)
    if not can_review_submissions(ctx):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found")

    groups = await queued_for_review(session, mission_impact=settings.ssvc_mission_impact)
    drafts = await waiting_isac_drafts(session)

    context = base_context(request, settings, ctx, await operator_name(session, ctx), "review")
    context.update(
        {
            "heading": "Review queue",
            "subheading": "Nothing reaches members until it passes through here.",
            "groups": [_review_group(group) for group in groups],
            "can_validate_groups": can_validate_in_bulk(ctx),
            "empty_message": "Nothing is waiting for review.",
            "isac_drafts": [_waiting_draft(ctx, draft) for draft in drafts],
        }
    )
    return render(request, "review.html", context)


def _waiting_draft(ctx: AuthContext, draft: WaitingDraft) -> dict[str, Any]:
    """One ISAC or automation draft, with the verbs this caller holds on it.

    Through the submitter-rights predicate the API asks, so an analyst sees the
    list and no button the API would refuse it.
    """
    submission = draft.submission
    if draft.by_automation:
        created_by = "the automation (KEV)"
    else:
        created_by = draft.created_by or "ISAC staff"
    return {
        "id": str(submission.id),
        "title": submission.title,
        "created_at": stamp(submission.created_at),
        "created_by": created_by,
        "by_automation": draft.by_automation,
        # The ISAC's own filing: an editor's verbs, whoever the caller's organisation is.
        "may_send": holds_submitter_rights(ctx, owner_is_isac=True, owner_is_caller=False),
    }


@router.post("/review/validate")
async def validate_review_group(
    request: Request,
    settings: SettingsDep,
    session: SessionDep,
    key: AttributionKeyDep,
    csrf_token: Annotated[str, Form()],
    submission_ids: Annotated[list[uuid.UUID], Form()],
) -> Response:
    """Validate one review group from the queue: the API's action, through the same service."""
    ctx, csrf_hash = await current_session(request, settings)
    require_csrf(csrf_token, csrf_hash)
    response = redirect_within_portal("/portal/review")
    try:
        validated = await validate_group(session, ctx, submission_ids, key=key)
        await session.commit()
    except GroupMemberNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found") from None
    except SubmissionError as exc:
        await session.rollback()
        set_notice(response, settings, "error", f"Nothing was validated: {exc}")
        return response
    set_notice(response, settings, "success", f"Validated {len(validated)} submissions.")
    return response


def _review_group(group: ReviewGroup) -> dict[str, Any]:
    return {
        "organisation": group.organisation,
        "source": str(group.source),
        "submitted_ids": [
            str(item.submission.id)
            for item in group.items
            if item.submission.state is SubmissionState.SUBMITTED
        ],
        "items": [
            {
                **submission_row(item.submission),
                "priority": str(item.priority) if item.priority else None,
                "priority_source": item.priority_source,
                "factors": ", ".join(
                    f"{k.replace('_', ' ')} {v}" for k, v in item.default.factors.items()
                ),
                "missing": ", ".join(
                    p.removeprefix("ssvc_").replace("_", " ") for p in item.default.missing
                ),
                "assignee": item.assignee,
            }
            for item in group.items
        ],
    }
