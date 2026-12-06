"""One submission in the portal: its detail screen, its workflow verbs, and filing one.

Authorization is not re-implemented here. Each verb calls the service the
native API calls, after the same policy predicate, so the portal cannot become
a second, weaker door to the same operations, and a button is shown only when
that predicate would allow it.
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse
from pydantic import ValidationError

from aivs_schemas.enums import (
    TLP,
    SubmissionState,
)
from aivs_schemas.models import SubmissionCreate
from aivs_server.audit.log import AuditAction, record_independently
from aivs_server.auth.attribution_key import AttributionKey
from aivs_server.auth.context import AuthContext
from aivs_server.auth.deps import (
    AttributionKeyDep,
    SessionDep,
    SettingsDep,
)
from aivs_server.auth.policy import (
    can_change_embargo,
    can_confirm_proxy_filing,
    can_review_submissions,
    can_transition_submission,
    can_view_submission,
    can_view_submission_receipts,
    is_isac_editor,
    require,
    uses_staff_database,
)
from aivs_server.config import Settings
from aivs_server.db.models import (
    Submission,
)
from aivs_server.notify.events import queue_visibility_notifications
from aivs_server.portal.shared import (
    TEMPLATES,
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
from aivs_server.portal.submitter_view import lint_hits, telemetry_rows
from aivs_server.services.acknowledgments import receipts_by_organisation
from aivs_server.services.attribution import is_submitted_by
from aivs_server.services.circles import active_circles
from aivs_server.services.coordination import coordinating_vendors
from aivs_server.services.distribution import DistributionError, distribute_submission
from aivs_server.services.embargo import embargo_waiting, release_early_and_announce
from aivs_server.services.member_staff_reads import (
    first_pass_of,
    submission_history,
)
from aivs_server.services.member_staff_writes import (
    confirm_own_proxy_filing,
    submit_own_submission,
    transition_own_submission,
)
from aivs_server.services.model_triage import latest_model_read
from aivs_server.services.provenance import consequential_changes
from aivs_server.services.proxy_filing import awaiting_confirmation
from aivs_server.services.publication import PublicationPausedError
from aivs_server.services.revocation import revocable, revoke_contribution
from aivs_server.services.submission_reads import object_count as object_count_of
from aivs_server.services.submission_reads import (
    object_raws,
)
from aivs_server.services.submissions import (
    STORAGE_ERRORS,
    SubmissionError,
    apply_transition,
    create_submission,
    is_isac_filing,
    load_submission,
)
from aivs_server.services.triage import shown_findings

__all__ = ["router"]

router = APIRouter(prefix="/portal", tags=["portal"])


@router.get("/submissions/{submission_id}", response_class=HTMLResponse)
async def submission_detail(
    submission_id: uuid.UUID,
    request: Request,
    settings: SettingsDep,
    session: SessionDep,
    key: AttributionKeyDep,
) -> Response:
    """One submission, its history, and the actions this analyst may take."""
    ctx, csrf_hash = await current_session(request, settings)
    submission = await load_submission(session, submission_id, for_update=False)
    owner_is_caller = submission is not None and is_submitted_by(key, submission, ctx.org_id)
    if submission is None or not can_view_submission(
        ctx, submission, owner_is_caller=owner_is_caller
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found")

    object_count = await object_count_of(session, submission.id)

    transitions = await submission_history(session, ctx, submission.id)

    actions, circles = await _available_actions(session, ctx, submission, key=key)

    receipts: list[dict[str, Any]] | None = None
    if can_view_submission_receipts(ctx):
        receipts = [
            {
                "org_slug": row.org_slug,
                "ack_type": str(row.ack_type),
                "via": str(row.via),
                "first_at": stamp(row.first_at),
                "occurrences": row.occurrences,
            }
            for row in await receipts_by_organisation(session, submission.id)
        ]

    context = base_context(request, settings, ctx, await operator_name(session, ctx), "submissions")
    context.update(
        {
            "submission": {
                **submission_row(submission),
                "summary": submission.summary,
                "object_count": object_count,
                "anonymous": submission.distribute_anonymously,
                "distributed_at": stamp(submission.distributed_at),
                "to_confirm": _to_confirm(ctx, submission, owner_is_caller=owner_is_caller),
            },
            "transitions": [
                {
                    "at": stamp(entry.at),
                    "from_state": str(entry.from_state) if entry.from_state else None,
                    "to_state": str(entry.to_state),
                    "reason": entry.reason,
                }
                for entry in transitions
            ],
            "actions": actions,
            "distribute_circles": circles,
            "distribute_vendors": await _coordinating_vendors(session) if circles else [],
            "receipts": receipts,
            "telemetry": await telemetry_rows(session, ctx, submission, key=key),
            "lint_hits": await lint_hits(session, ctx, submission, key=key),
            "first_pass": await _first_pass_view(session, ctx, submission),
            "model_check": await _model_check_view(session, ctx, submission),
            "csrf_token": request.cookies.get("aivs_csrf", ""),
        }
    )
    del csrf_hash
    return render(request, "submission_detail.html", context)


async def _first_pass_view(
    session: SessionDep, ctx: AuthContext, submission: Submission
) -> dict[str, Any] | None:
    """The first pass's latest notes, as this reader may see them."""
    row = await first_pass_of(session, ctx, submission.id)
    if row is None:
        return None
    return {
        "returned": submission.state is SubmissionState.RETURNED,
        "findings": shown_findings(row, reviewer=can_review_submissions(ctx)),
        "at": stamp(row.created_at),
    }


async def _model_check_view(
    session: SessionDep, ctx: AuthContext, submission: Submission
) -> dict[str, Any] | None:
    """The model's latest read, to a reviewer alone (shadow, SF-96); ``None`` to
    anyone else, whose request does not query it at all."""
    if not can_review_submissions(ctx):
        return None
    row = await latest_model_read(session, submission.id)
    if row is None:
        return None
    return {
        "outcome": row.outcome,
        "model": row.model_reported or row.model_id,
        "provider": row.provider,
        "findings": list(row.findings),
        "at": stamp(row.created_at),
    }


def _to_confirm(
    ctx: AuthContext, submission: Submission, *, owner_is_caller: bool
) -> dict[str, str] | None:
    """A filing waiting for the person who may confirm it, and when silence would
    (``""`` when it never does); ``None`` for anyone else, or nothing waiting."""
    pending = awaiting_confirmation(submission, dt.datetime.now(dt.UTC))
    if not pending or not can_confirm_proxy_filing(ctx, owner_is_caller=owner_is_caller):
        return None
    return {"confirm_by": stamp(submission.proxy_confirm_by)}


async def _available_actions(
    session: SessionDep,
    ctx: AuthContext,
    submission: Submission,
    key: AttributionKey,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Which workflow verbs this caller may perform, and where they may release.

    Derived from the policy predicates rather than restated, so a button never
    appears for something the API would refuse.
    """
    owner_is_isac = await is_isac_filing(session, key, submission)
    owner_is_caller = is_submitted_by(key, submission, ctx.org_id)
    verbs = [
        (SubmissionState.SUBMITTED, "submit", "Send for review", True),
        (SubmissionState.VALIDATED, "validate", "Accept for sharing", True),
        (SubmissionState.WITHDRAWN, "withdraw", "Withdraw", False),
    ]
    actions = [
        {"verb": verb, "label": label, "primary": primary, "acknowledge": [], "reason": False}
        for target, verb, label, primary in verbs
        if can_transition_submission(
            ctx, submission, target, owner_is_isac=owner_is_isac, owner_is_caller=owner_is_caller
        )
    ]
    if awaiting_confirmation(submission, dt.datetime.now(dt.UTC)) and can_confirm_proxy_filing(
        ctx, owner_is_caller=owner_is_caller
    ):
        actions.insert(
            0,
            {
                "verb": "confirm",
                "label": "Confirm we sent this",
                "primary": True,
                "acknowledge": [],
                "reason": False,
            },
        )
    if can_change_embargo(ctx) and await embargo_waiting(session, submission.id):
        # Q53: how an editor acts on a coordinated embargo's vendor saying it is
        # ready, and the escape hatch for any embargo. Re-checks the content rules.
        actions.append(
            {
                "verb": "release_embargo",
                "label": "Release embargo now",
                "primary": False,
                "acknowledge": [],
                "reason": True,
            }
        )
    if is_isac_editor(ctx) and revocable(submission):
        actions.append(
            {
                "verb": "revoke",
                "label": "Revoke",
                "primary": False,
                "acknowledge": [],
                "reason": True,
            }
        )
    for action in actions:
        if action["verb"] == "validate":
            # The AI gate's changes, each a checkbox the editor ticks by name:
            # a routine click must not carry a consequential machine change.
            raws = await object_raws(session, submission.id)
            action["acknowledge"] = await consequential_changes(session, submission, raws)

    circles: list[dict[str, Any]] = []
    if can_transition_submission(
        ctx,
        submission,
        SubmissionState.DISTRIBUTED,
        owner_is_isac=owner_is_isac,
        owner_is_caller=owner_is_caller,
    ):
        circles = [
            {"id": str(row.id), "name": row.name, "minimum_tlp": tlp_label(row.minimum_tlp)}
            for row in await active_circles(session)
        ]

    return actions, circles


async def _coordinating_vendors(session: SessionDep) -> list[dict[str, str]]:
    """The organisations an editor may name as a coordinated embargo's vendor (Q53)."""
    return [
        {"id": str(vendor.id), "name": vendor.name}
        for vendor in await coordinating_vendors(session)
    ]


def _parse_coordinating_vendor(form: Any) -> uuid.UUID | None:
    """The vendor the distribute form names, or ``None`` for an ordinary embargo."""
    raw = str(form.get("coordinating_vendor_org_id") or "").strip()
    if not raw:
        return None
    try:
        return uuid.UUID(raw)
    except ValueError as exc:
        message = "the coordinating vendor could not be read"
        raise SubmissionError(message) from exc


# ---------------------------------------------------------------------------
# Workflow actions
# ---------------------------------------------------------------------------
def _parse_distribute_form(form: Any) -> tuple[list[uuid.UUID], dt.datetime | None]:
    """Read the distribute form, or raise :class:`SubmissionError`.

    ``release_at`` arrives from an HTML ``datetime-local`` input, which carries
    no offset. It is interpreted as UTC and labelled as such in the form, rather
    than guessed from the browser -- a guess here would shift an embargo by
    whatever the analyst's timezone happens to be.
    """
    selected = [value for value in form.getlist("circle_ids") if isinstance(value, str)]
    if not selected:
        message = "select at least one circle to distribute to"
        raise SubmissionError(message)

    try:
        circle_ids = [uuid.UUID(value) for value in selected]
    except ValueError as exc:
        message = "a selected circle identifier was malformed"
        raise SubmissionError(message) from exc

    raw_release = str(form.get("release_at") or "").strip()
    if not raw_release:
        return circle_ids, None

    try:
        release_at = dt.datetime.fromisoformat(raw_release)
    except ValueError as exc:
        message = "the hold-until time could not be read"
        raise SubmissionError(message) from exc

    if release_at.tzinfo is None:
        return circle_ids, release_at.replace(tzinfo=dt.UTC)
    # A value carrying an offset (a hand-built form, or a client that sends
    # one) is converted, not relabelled: replacing the zone moved the embargo
    # by the offset, silently.
    try:
        return circle_ids, release_at.astimezone(dt.UTC)
    except OverflowError as exc:
        message = "the hold-until time is past the latest an embargo can hold"
        raise SubmissionError(message) from exc


@router.post("/submissions/{submission_id}/{verb}")
async def perform_action(
    submission_id: uuid.UUID,
    verb: str,
    request: Request,
    settings: SettingsDep,
    session: SessionDep,
    key: AttributionKeyDep,
    csrf_token: Annotated[str, Form()],
) -> Response:
    """Perform a workflow verb from the detail screen.

    Authorization is not re-implemented here: the same service functions the
    native API uses are called, so the portal cannot become a second, weaker
    door to the same operations.
    """
    ctx, csrf_hash = await current_session(request, settings)
    require_csrf(csrf_token, csrf_hash)

    # Locked here only on the staff login. A member's verbs take the lock on
    # the staff session that writes them (``member_staff_writes``): locking
    # the row here too would leave that transaction waiting on this one.
    submission = await load_submission(session, submission_id, for_update=uses_staff_database(ctx))
    if submission is None or not can_view_submission(
        ctx, submission, owner_is_caller=is_submitted_by(key, submission, ctx.org_id)
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found")

    targets = {
        "submit": SubmissionState.SUBMITTED,
        "validate": SubmissionState.VALIDATED,
        "withdraw": SubmissionState.WITHDRAWN,
    }
    if verb not in {"distribute", "confirm", "revoke", "release_embargo", *targets}:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Not found")
    if verb == "release_embargo":
        require(can_change_embargo(ctx), "embargo_release_requires_isac_editor")

    if verb == "distribute":
        # Refuse before acting, exactly as the native API does. distribute_submission
        # performs no authorization of its own -- its contract puts that on the
        # caller -- and the only check made so far is can_view_submission, which
        # passes for the submitter. Relying on apply_transition to raise afterwards
        # meant the visibility rows, the attribution rewrite and the audit record
        # were all written first and then rolled back: correct only for as long as
        # nothing catches that exception.
        require(
            can_transition_submission(
                ctx,
                submission,
                SubmissionState.DISTRIBUTED,
                owner_is_isac=await is_isac_filing(session, key, submission),
                owner_is_caller=is_submitted_by(key, submission, ctx.org_id),
            ),
            "portal_distribute",
        )

    response = redirect_within_portal(f"/portal/submissions/{submission_id}")

    try:
        # Form parsing lives inside the try: its failures ("select at least one
        # circle", "the hold-until time could not be read") are ordinary operator
        # mistakes raised as SubmissionError, and outside the block they reached
        # the catch-all handler and became a 500.
        await _perform_verb(verb, targets, request, settings, session, ctx, submission, key=key)
        await session.commit()
    except (SubmissionError, DistributionError, PublicationPausedError, ValueError) as exc:
        await session.rollback()
        # The same refusal the API records (api.submissions._refused), through
        # the other door, so the same row: a content rule declining a verb is
        # not an authorization failure, and authz.denied stays for require().
        await record_independently(
            action=AuditAction.SUBMISSION_TRANSITION_REFUSED,
            ctx=ctx,
            outcome="failure",
            resource_type="submission",
            resource_id=str(submission_id),
            details={"verb": verb, "reason": str(exc)},
        )
        set_notice(response, settings, "error", str(exc))

    return response


async def _perform_verb(
    verb: str,
    targets: dict[str, SubmissionState],
    request: Request,
    settings: Settings,
    session: SessionDep,
    ctx: AuthContext,
    submission: Submission,
    key: AttributionKey,
) -> None:
    """Run one workflow verb: ISAC staff on a submission they hold under a row lock,
    a member's verbs on the staff session that locks and writes them.

    Raises the service's own error on refusal; the caller commits once, or
    rolls back and tells the operator why.
    """
    if verb == "distribute":
        await _distribute_from_portal(request, session, ctx, submission, key=key)
    elif verb == "confirm":
        await confirm_own_proxy_filing(session, ctx, submission.id, key=key)
    elif verb == "revoke":
        reason = str((await request.form()).get("reason", "")).strip()
        await revoke_contribution(session, ctx, submission, key=key, reason=reason)
    elif verb == "release_embargo":
        release_reason = str((await request.form()).get("reason", "")).strip() or None
        await release_early_and_announce(
            session, ctx, key=key, submission_id=submission.id, reason=release_reason
        )
    elif verb == "submit":
        await submit_own_submission(
            session,
            ctx,
            submission.id,
            reason=None,
            hourly_limit=settings.contribution_hourly_limit,
            key=key,
        )
    elif verb == "validate":
        acknowledged = frozenset(
            str(value) for value in (await request.form()).getlist("acknowledge")
        )
        await apply_transition(
            session, ctx, submission, targets[verb], acknowledged_changes=acknowledged, key=key
        )
    else:
        await transition_own_submission(
            session, ctx, submission.id, targets[verb], reason=None, key=key
        )


async def _distribute_from_portal(
    request: Request,
    session: SessionDep,
    ctx: AuthContext,
    submission: Submission,
    key: AttributionKey,
) -> None:
    form = await request.form()
    circle_ids, release_at = _parse_distribute_form(form)
    result = await distribute_submission(
        session,
        ctx,
        submission,
        circle_ids=circle_ids,
        release_at=release_at,
        vendor_org_id=_parse_coordinating_vendor(form),
        key=key,
    )
    await apply_transition(session, ctx, submission, SubmissionState.DISTRIBUTED, key=key)
    # The same queue the API path writes, in the same transaction as the
    # visibility rows. Omitted here originally, so a distribution made
    # from this screen -- the one ISAC analysts actually work in --
    # notified nobody, silently. The asymmetry was sharpest in the case
    # that matters: an *embargoed* distribution was still announced,
    # because the sweeper queues at release, so only immediate
    # distributions went unannounced.
    if not result.embargoed:
        await queue_visibility_notifications(
            session,
            key=key,
            submission_id=submission.id,
            circle_ids=list(circle_ids),
            visible_at=result.date_added,
            now=result.date_added,
        )


# ---------------------------------------------------------------------------
# Filing
# ---------------------------------------------------------------------------
@router.get("/submit", response_class=HTMLResponse)
async def submit_form(request: Request, settings: SettingsDep, session: SessionDep) -> Response:
    ctx, _csrf_hash = await current_session(request, settings)
    context = base_context(request, settings, ctx, await operator_name(session, ctx), "submit")
    context.update({"form": {}, "error": None, "csrf_token": request.cookies.get("aivs_csrf", "")})
    return render(request, "submit.html", context)


def _first_validation_message(exc: ValidationError) -> str:
    """One readable line from a request-model error, naming the field."""
    error = exc.errors(include_input=False)[0]
    field = ".".join(str(part) for part in error.get("loc", ())) or "submission"
    return f"{field}: {error.get('msg', 'invalid value')}"


@router.post("/submit", response_class=HTMLResponse)
async def submit_finding(
    request: Request,
    settings: SettingsDep,
    session: SessionDep,
    key: AttributionKeyDep,
    title: Annotated[str, Form()],
    discovery_scope: Annotated[str, Form()],
    tlp: Annotated[str, Form()],
    bundle: Annotated[str, Form()],
    csrf_token: Annotated[str, Form()],
    summary: Annotated[str, Form()] = "",
    credit_my_firm: Annotated[str, Form()] = "",
) -> Response:
    """Create a draft from the form.

    Calls the same service the API does, so the validation a member gets here is
    the validation they would get there.
    """
    ctx, csrf_hash = await current_session(request, settings)
    require_csrf(csrf_token, csrf_hash)

    form_values = {"title": title, "summary": summary, "bundle": bundle}

    def failure(message: str) -> Response:
        context = base_context(request, settings, ctx, "", "submit")
        context.update(
            {
                "form": form_values,
                "error": message,
                "csrf_token": request.cookies.get("aivs_csrf", ""),
            }
        )
        return TEMPLATES.TemplateResponse(
            request, "submit.html", context, status_code=status.HTTP_400_BAD_REQUEST
        )

    try:
        parsed = json.loads(bundle)
    except json.JSONDecodeError as exc:
        return failure(f"The bundle is not valid JSON: {exc.msg} (line {exc.lineno}).")

    # The API's own request model, so the two ingest surfaces cannot disagree
    # about what a legal submission is. They did: the form carried no length
    # bounds, an over-long title reached the database, and the member got an
    # opaque 500 instead of their form back (finding #7).
    # The scope goes to the model as the string the form sent. Converting it to
    # the enum first refused an unknown value with the enum's message and let a
    # reserved one through to the model's, so the form told the two apart.
    try:
        payload = SubmissionCreate.model_validate(
            {
                "title": title,
                "summary": summary or None,
                "tlp": TLP(tlp),
                "discovery_scope": discovery_scope,
                # Unticked asks for nothing, which is the owner's default:
                # anonymous for a member (Mike, Q16), the ISAC's own for the ISAC.
                "distribute_anonymously": False if credit_my_firm else None,
                "bundle": parsed,
            }
        )
    except ValidationError as exc:
        return failure(_first_validation_message(exc))
    except ValueError as exc:
        return failure(str(exc))

    try:
        submission = await create_submission(
            session,
            ctx,
            title=payload.title,
            summary=payload.summary,
            tlp=payload.tlp,
            discovery_scope=payload.discovery_scope,
            distribute_anonymously=payload.distribute_anonymously,
            bundle=payload.bundle,
            filed_for=None,
            via="portal",
            key=key,
        )
        # One commit, so the submission and the record of it land together. A
        # second SUBMISSION_CREATED row used to be written here after the first
        # commit: two rows for one event in a table that cannot be corrected,
        # and a failure between them left the submission recorded only once.
        await session.commit()
    except (SubmissionError, ValueError) as exc:
        await session.rollback()
        return failure(str(exc))
    except STORAGE_ERRORS:
        await session.rollback()
        return failure(
            "Part of the submission is longer or otherwise different from what can "
            "be stored. Check the length of names and descriptions in the bundle."
        )

    return redirect_within_portal(f"/portal/submissions/{submission.id}")
