"""Proposals: values another firm suggests for one object it can read (Phase I, slice I4; SF-103).

Only the owner versions an object (SF-48), so a vendor that knows "fixed in
4.2.1" for a member's advisory had no channel for it. A proposal is an
ordinary submission of kind ``proposal`` -- filed, tagged and anonymous by
default like any filing -- with what it proposes held beside it in
``submission_proposals``. It stores no ``stix_objects`` row, never leaves
draft (a check on ``submissions`` holds that for any writer), and so is never
in front of a member: not as a filter, but by where it lives.

**What may be proposed** is an allow-list per type (:data:`PROPOSABLE`): what
is fixed, what is affected and what to do about it. Never attribution,
provenance, markings, anonymity, scores or the disclosure state. Each value is
parsed at filing against the type's 2.0 definition, applied to the target, so
the owner is never shown a proposal it could not accept.

**Who sees one.** Its proposer, by the submission's own tag; ISAC reviewers,
as they see every submission's record; and the target's owner, found by the
owner computing its own owner token for the id and comparing it with the one
stored at filing. Nothing here reads who filed the target, and a member's
request reaches the proposal only through this module, on the staff login.
Everyone else is told there is no such proposal (SF-47).

**Accepting** files the owner's own new version, built here from the owner's
latest distributed version and the proposed values, as a draft in the owner's
name for the ordinary review. It is refused when the target has a newer
version than the one proposed against. The stored draft records the proposal
in provenance 1.1, naming the proposer only if it asked for credit; and its
bundle cannot be replaced, so what provenance says was proposed is what the
draft carries. A machine's accepted values stay a machine's to the AI gate
(``provenance.consequential_changes``).
"""

from __future__ import annotations

import copy
import datetime as dt
import re
import uuid
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aivs_schemas.enums import (
    VISIBLE_SUBMISSION_STATES,
    ProposalOutcome,
    SubmissionKind,
    SubmissionSource,
    SubmissionState,
)
from aivs_schemas.extension.builders import (
    AIVS_INTEL_EXTENSION_ID,
    AIVS_PROVENANCE_1_1_EXTENSION_ID,
    AIVS_PROVENANCE_EXTENSION_ID,
    ExtensionValidationError,
    provenance_body,
    validate_intel_extension,
)
from aivs_server.audit.log import AuditAction, record
from aivs_server.auth.attribution_key import AttributionKey
from aivs_server.auth.context import AuthContext
from aivs_server.auth.policy import (
    ISAC_FILER_TYPES,
    can_view_submission,
    holds_submitter_rights,
    is_active,
    require,
    submission_within_ceiling,
    uses_staff_database,
)
from aivs_server.db.engine import get_sessionmaker
from aivs_server.db.models import (
    Distribution,
    StixObject,
    Submission,
    SubmissionProposal,
    SubmissionTransition,
)
from aivs_server.services.attribution import (
    ISAC_OWNER,
    FilingRecord,
    is_submitted_by,
    record_filing,
    submitter_of,
)
from aivs_server.services.submissions import (
    SubmissionError,
    create_submission,
    is_isac_filing,
    record_transition,
    resolve_anonymity,
    source_for,
    submitter_identity_id,
)
from aivs_server.services.visible import visible_objects
from aivs_server.taxii.resources import to_taxii_timestamp, truncate_to_taxii_precision

__all__ = [
    "MAX_CHANGES",
    "PROPOSABLE",
    "ProposalNotFoundError",
    "ProposalRefusedError",
    "ProposalStaleError",
    "ProposalView",
    "accept_proposal",
    "decline_proposal",
    "file_proposal",
    "list_proposals",
    "read_proposal",
    "with_changes",
    "withdraw_proposal",
]

#: The top-level 2.0 properties another firm may propose, by the target's type.
PROPOSABLE: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        "vulnerability": frozenset(
            {"affected_products", "remediation_summary", "workaround_available"}
        ),
        "course-of-action": frozenset(
            {"category", "action_type", "restart_required", "residual_risk", "validation_check"}
        ),
    }
)

#: One affected product's fixed versions, by its position in the target's list:
#: "fixed in 4.2.1" without restating every product beside it.
_FIXED_VERSIONS: Final = re.compile(r"^affected_products/(0|[1-9][0-9]?)/fixed_versions$")

#: The most paths one proposal names.
MAX_CHANGES: Final = 20

#: The one answer for a proposal, or a target, the caller may not see.
NOT_FOUND: Final = "no such proposal"
UNKNOWN_TARGET: Final = "no object you can read has that id"


class ProposalNotFoundError(LookupError):
    """Absent, or not the caller's to see: one answer (SF-47)."""


class ProposalRefusedError(ValueError):
    """A caller who may see the proposal, or the target, asked for what it may not do."""


class ProposalStaleError(Exception):
    """The target has a newer version than the one the proposal was made against."""


@dataclass(frozen=True)
class ProposalView:
    """A proposal as one caller may see it."""

    id: uuid.UUID
    target_stix_id: str
    target_modified: dt.datetime
    changes: dict[str, Any]
    outcome: ProposalOutcome
    source: SubmissionSource
    created_at: dt.datetime
    decided_at: dt.datetime | None
    #: Named only when the proposer asked for credit, and to the owner and the
    #: ISAC; the proposer itself is shown its own.
    proposer_org_id: uuid.UUID | None
    #: The owner's draft new version: shown to whoever may decide, and to ISAC
    #: reviewers, who see that draft's record anyway.
    accepted_submission_id: uuid.UUID | None
    #: Whether this caller may accept or decline it.
    decides: bool


# ---------------------------------------------------------------------------
# The session
# ---------------------------------------------------------------------------
@asynccontextmanager
async def _staff(session: AsyncSession, ctx: AuthContext) -> AsyncIterator[AsyncSession]:
    """The caller's own session when it is staff, else a staff session of its own.

    A staff session is committed on a clean exit and rolled back on an error;
    the caller's own is left to the caller.
    """
    if uses_staff_database(ctx):
        yield session
        return
    async with get_sessionmaker()() as staff:
        try:
            yield staff
            await staff.commit()
        except BaseException:
            await staff.rollback()
            raise


# ---------------------------------------------------------------------------
# Who may see and decide
# ---------------------------------------------------------------------------
def _decides(ctx: AuthContext, proposal: SubmissionProposal, key: AttributionKey) -> bool:
    """Whether ``ctx`` holds the owner's rights over the proposal's target.

    The owner is whoever's token the target was stored with: the ISAC's is
    the constant, decided by an ISAC editor; a member's is computed from its
    own id, so a firm finds what targets its objects and nobody else's.
    """
    if not is_active(ctx):
        return False
    if proposal.target_owner_token == ISAC_OWNER:
        return holds_submitter_rights(ctx, owner_is_isac=True, owner_is_caller=False)
    owns = key.owner_token(ctx.org_id, proposal.target_stix_id) == proposal.target_owner_token
    return holds_submitter_rights(ctx, owner_is_isac=False, owner_is_caller=owns)


def _reads(
    ctx: AuthContext, submission: Submission, proposal: SubmissionProposal, key: AttributionKey
) -> bool:
    """The proposer and ISAC reviewers (``can_view_submission``), and the owner."""
    if can_view_submission(
        ctx, submission, owner_is_caller=is_submitted_by(key, submission, ctx.org_id)
    ):
        return True
    return submission_within_ceiling(ctx, submission) and _decides(ctx, proposal, key)


async def _load(
    db: AsyncSession, proposal_id: uuid.UUID, *, for_update: bool
) -> tuple[SubmissionProposal, Submission] | None:
    query = (
        select(SubmissionProposal, Submission)
        .join(Submission, Submission.id == SubmissionProposal.submission_id)
        .where(SubmissionProposal.submission_id == proposal_id)
    )
    if for_update:
        query = query.with_for_update().execution_options(populate_existing=True)
    row = (await db.execute(query)).tuples().first()
    return None if row is None else (row[0], row[1])


async def _readable(
    db: AsyncSession,
    ctx: AuthContext,
    proposal_id: uuid.UUID,
    key: AttributionKey,
    *,
    for_update: bool,
) -> tuple[SubmissionProposal, Submission]:
    loaded = await _load(db, proposal_id, for_update=for_update)
    if loaded is None or not _reads(ctx, loaded[1], loaded[0], key):
        raise ProposalNotFoundError(NOT_FOUND)
    return loaded


def _require_open(proposal: SubmissionProposal) -> None:
    if proposal.outcome is not ProposalOutcome.OPEN:
        msg = f"this proposal is already {proposal.outcome.value}"
        raise ProposalRefusedError(msg)


# ---------------------------------------------------------------------------
# What may be proposed
# ---------------------------------------------------------------------------
def _intel_body(raw: Mapping[str, Any]) -> Mapping[str, Any]:
    body = (raw.get("extensions") or {}).get(AIVS_INTEL_EXTENSION_ID)
    if not isinstance(body, Mapping):
        msg = "nothing on this object can be proposed: it does not carry the AIVS 2.0 extension"
        raise ProposalRefusedError(msg)
    return body


def _is_proposable(path: str, object_type: str, body: Mapping[str, Any]) -> bool:
    if path in PROPOSABLE.get(object_type, frozenset()):
        return True
    match = _FIXED_VERSIONS.match(path)
    products = body.get("affected_products")
    return (
        match is not None
        and object_type == "vulnerability"
        and isinstance(products, list)
        and int(match[1]) < len(products)
    )


def _apply(body: dict[str, Any], path: str, value: Any) -> None:
    match = _FIXED_VERSIONS.match(path)
    if match is None:
        body[path] = value
        return
    product = dict(body["affected_products"][int(match[1])])
    product["fixed_versions"] = value
    body["affected_products"] = [
        product if index == int(match[1]) else other
        for index, other in enumerate(body["affected_products"])
    ]


def with_changes(raw: Mapping[str, Any], changes: Mapping[str, Any]) -> dict[str, Any]:
    """``raw`` with ``changes`` applied to its 2.0 body, refused unless every path may be proposed.

    The result is validated against the type's definition, so a value the
    owner could not accept is refused here, naming the path, and never shown.
    """
    if not changes or len(changes) > MAX_CHANGES:
        msg = f"a proposal names between 1 and {MAX_CHANGES} paths"
        raise ProposalRefusedError(msg)
    object_type = str(raw.get("type"))
    body = _intel_body(raw)
    refused = sorted(path for path in changes if not _is_proposable(path, object_type, body))
    if refused:
        msg = f"these cannot be proposed on a {object_type}: {', '.join(refused)}"
        raise ProposalRefusedError(msg)
    changed = copy.deepcopy(dict(body))
    for path, value in changes.items():
        _apply(changed, path, copy.deepcopy(value))
    if changed == body:
        msg = "this proposal changes nothing: every value is the one the object has"
        raise ProposalRefusedError(msg)
    candidate = {
        **copy.deepcopy(dict(raw)),
        "extensions": {**dict(raw.get("extensions") or {}), AIVS_INTEL_EXTENSION_ID: changed},
    }
    try:
        validate_intel_extension(candidate)
    except ExtensionValidationError as exc:
        raise ProposalRefusedError(str(exc)) from exc
    return candidate


# ---------------------------------------------------------------------------
# Filing
# ---------------------------------------------------------------------------
async def _latest_readable(
    db: AsyncSession, ctx: AuthContext, stix_id: str, now: dt.datetime
) -> tuple[StixObject, Submission] | None:
    """The newest version of ``stix_id`` that ``ctx`` can read, with its submission."""
    row = (
        (
            await db.execute(
                visible_objects(ctx, now)
                .add_columns(Submission)
                .where(StixObject.stix_id == stix_id)
                .order_by(StixObject.modified.desc())
                .limit(1)
            )
        )
        .tuples()
        .first()
    )
    return None if row is None else (row[0], row[1])


def _owned_by_caller(ctx: AuthContext, target: StixObject, key: AttributionKey) -> bool:
    if target.owner_token == ISAC_OWNER:
        return ctx.org_type in ISAC_FILER_TYPES
    return key.owner_token(ctx.org_id, target.stix_id) == target.owner_token


async def file_proposal(
    session: AsyncSession,
    ctx: AuthContext,
    *,
    target_stix_id: str,
    changes: Mapping[str, Any],
    credit: bool,
    key: AttributionKey,
    now: dt.datetime,
) -> uuid.UUID:
    """File a proposal against the newest version of ``target_stix_id`` the caller can read."""
    async with _staff(session, ctx) as db:
        found = await _latest_readable(db, ctx, target_stix_id, now)
        if found is None or not is_active(ctx):
            raise ProposalNotFoundError(UNKNOWN_TARGET)
        target, target_submission = found
        # The owner files a new version instead. Refused as a policy, not a
        # bad request: it tells the caller only what its own token already does.
        require(not _owned_by_caller(ctx, target, key), "proposal_on_own_object")
        with_changes(target.raw, changes)
        submission = await _file(db, ctx, target, target_submission, credit=credit, key=key)
        db.add(
            SubmissionProposal(
                submission_id=submission.id,
                target_stix_id=target.stix_id,
                target_modified=target.modified,
                target_owner_token=target.owner_token,
                changes=dict(changes),
            )
        )
        await db.flush()
        return submission.id


async def _file(
    db: AsyncSession,
    ctx: AuthContext,
    target: StixObject,
    target_submission: Submission,
    *,
    credit: bool,
    key: AttributionKey,
) -> Submission:
    """The proposal's submission, filed in the caller's name, with its history and audit row.

    Handled like the target: its TLP and scope, which the proposer read it under.
    """
    anonymous = resolve_anonymity(
        False if credit else None, owner_is_isac=ctx.org_type in ISAC_FILER_TYPES
    )
    submission = Submission(
        kind=SubmissionKind.PROPOSAL,
        state=SubmissionState.DRAFT,
        source=source_for(ctx),
        tlp=target_submission.tlp,
        discovery_scope=target_submission.discovery_scope,
        distribute_anonymously=anonymous,
        title=f"A proposal for a {target.type}",
        summary=None,
    )
    filing = FilingRecord(
        org_id=ctx.org_id, created_by=ctx.operator_id, proxy_editor=None, proxy_consent=None
    )
    await record_filing(db, key, submission, filing)
    db.add(
        SubmissionTransition(
            submission_id=submission.id,
            from_state=None,
            to_state=SubmissionState.DRAFT,
            actor_org_id=ctx.org_id,
            actor_operator_id=ctx.operator_id,
            reason="proposed",
        )
    )
    await record(
        db,
        action=AuditAction.SUBMISSION_CREATED,
        ctx=ctx,
        resource_type="submission",
        resource_id=str(submission.id),
        details={
            "kind": SubmissionKind.PROPOSAL.value,
            "tlp": str(submission.tlp),
            "object_count": 0,
            "anonymous": anonymous,
            "via": "proposal",
        },
    )
    return submission


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------
async def _view(
    db: AsyncSession,
    ctx: AuthContext,
    proposal: SubmissionProposal,
    submission: Submission,
    key: AttributionKey,
) -> ProposalView:
    decides = _decides(ctx, proposal, key)
    mine = is_submitted_by(key, submission, ctx.org_id)
    shows_decision = decides or (uses_staff_database(ctx) and not mine)
    proposer: uuid.UUID | None = ctx.org_id if mine else None
    if not mine and not submission.distribute_anonymously:
        proposer = await submitter_of(db, submission)
    return ProposalView(
        id=submission.id,
        target_stix_id=proposal.target_stix_id,
        target_modified=proposal.target_modified,
        changes=dict(proposal.changes),
        outcome=proposal.outcome,
        source=submission.source,
        created_at=submission.created_at,
        decided_at=proposal.decided_at,
        proposer_org_id=proposer,
        accepted_submission_id=proposal.accepted_submission_id if shows_decision else None,
        decides=decides,
    )


async def read_proposal(
    session: AsyncSession, ctx: AuthContext, proposal_id: uuid.UUID, *, key: AttributionKey
) -> ProposalView:
    async with _staff(session, ctx) as db:
        proposal, submission = await _readable(db, ctx, proposal_id, key, for_update=False)
        return await _view(db, ctx, proposal, submission, key)


async def list_proposals(
    session: AsyncSession, ctx: AuthContext, *, key: AttributionKey
) -> list[ProposalView]:
    """Every proposal ``ctx`` may read, newest first: its own, and those on its objects.

    Filtered here rather than in SQL, because the owner's half of the
    question is a token computed per target from the caller's own id.
    """
    async with _staff(session, ctx) as db:
        rows = (
            await db.execute(
                select(SubmissionProposal, Submission)
                .join(Submission, Submission.id == SubmissionProposal.submission_id)
                .order_by(Submission.created_at.desc(), Submission.id)
            )
        ).tuples()
        return [
            await _view(db, ctx, proposal, submission, key)
            for proposal, submission in rows.all()
            if _reads(ctx, submission, proposal, key)
        ]


# ---------------------------------------------------------------------------
# Deciding
# ---------------------------------------------------------------------------
def _require_decider(ctx: AuthContext, proposal: SubmissionProposal, key: AttributionKey) -> None:
    require(_decides(ctx, proposal, key), "proposal_decided_by_its_target_owner")


async def _close(
    db: AsyncSession,
    ctx: AuthContext,
    proposal: SubmissionProposal,
    submission: Submission,
    outcome: ProposalOutcome,
    *,
    now: dt.datetime,
) -> None:
    """Record the outcome and withdraw the proposal's submission, audited as its transition."""
    proposal.outcome = outcome
    proposal.decided_at = now
    await record_transition(db, ctx, submission, SubmissionState.WITHDRAWN, reason=outcome.value)


async def decline_proposal(
    session: AsyncSession,
    ctx: AuthContext,
    proposal_id: uuid.UUID,
    *,
    key: AttributionKey,
    now: dt.datetime,
) -> None:
    async with _staff(session, ctx) as db:
        proposal, submission = await _readable(db, ctx, proposal_id, key, for_update=True)
        _require_decider(ctx, proposal, key)
        _require_open(proposal)
        await _close(db, ctx, proposal, submission, ProposalOutcome.DECLINED, now=now)


async def withdraw_proposal(
    session: AsyncSession,
    ctx: AuthContext,
    proposal_id: uuid.UUID,
    *,
    key: AttributionKey,
    now: dt.datetime,
) -> None:
    """The proposer takes its proposal back, as a submitter withdraws a draft."""
    async with _staff(session, ctx) as db:
        proposal, submission = await _readable(db, ctx, proposal_id, key, for_update=True)
        require(
            holds_submitter_rights(
                ctx,
                owner_is_isac=await is_isac_filing(db, key, submission),
                owner_is_caller=is_submitted_by(key, submission, ctx.org_id),
            ),
            "proposal_withdrawn_by_its_proposer",
        )
        _require_open(proposal)
        await _close(db, ctx, proposal, submission, ProposalOutcome.WITHDRAWN, now=now)


async def accept_proposal(
    session: AsyncSession,
    ctx: AuthContext,
    proposal_id: uuid.UUID,
    *,
    key: AttributionKey,
    now: dt.datetime,
) -> uuid.UUID:
    """File the owner's new version carrying the proposed values, as a draft. Returns its id.

    Under the proposal's row lock, so two accepts, or an accept and a
    decline, cannot both happen: the second finds it decided.
    """
    async with _staff(session, ctx) as db:
        proposal, submission = await _readable(db, ctx, proposal_id, key, for_update=True)
        _require_decider(ctx, proposal, key)
        _require_open(proposal)
        current = await _owners_latest(db, proposal)
        if current is None or current[0].modified != proposal.target_modified:
            raise ProposalStaleError(_STALE)
        accepted = await _file_new_version(db, ctx, proposal, current, key=key, now=now)
        await _record_proposer(db, submission, proposal, accepted)
        proposal.accepted_submission_id = accepted.id
        await _close(db, ctx, proposal, submission, ProposalOutcome.ACCEPTED, now=now)
        await db.flush()
        return accepted.id


_STALE: Final = (
    "the object has a newer version than the one this proposal was made against; "
    "the proposer can propose against the newer one"
)


async def _owners_latest(
    db: AsyncSession, proposal: SubmissionProposal
) -> tuple[StixObject, Submission] | None:
    """The owner's newest distributed version of the target, by its owner token."""
    row = (
        (
            await db.execute(
                select(StixObject, Submission)
                .join(Submission, Submission.id == StixObject.submission_id)
                .join(Distribution, Distribution.stix_object_id == StixObject.id)
                .where(
                    StixObject.stix_id == proposal.target_stix_id,
                    StixObject.owner_token == proposal.target_owner_token,
                    Submission.state.in_(tuple(VISIBLE_SUBMISSION_STATES)),
                )
                .order_by(StixObject.modified.desc())
                .limit(1)
            )
        )
        .tuples()
        .first()
    )
    return None if row is None else (row[0], row[1])


def _next_version(
    raw: Mapping[str, Any], changes: Mapping[str, Any], now: dt.datetime
) -> dict[str, Any]:
    """The owner's next version: the proposed values, a later ``modified``, the submitter's claims.

    The reviewer fields are dropped, as ingest refuses them: validate writes
    this version's own. So is any provenance 1.1, which only the server writes.
    """
    candidate = with_changes(raw, changes)
    previous = dt.datetime.fromisoformat(str(raw["modified"]).replace("Z", "+00:00"))
    modified = max(truncate_to_taxii_precision(now), previous + dt.timedelta(milliseconds=1))
    claims = {
        name: value
        for name, value in provenance_body(raw).items()
        if name in {"generated_by", "factors"}
    }
    extensions = {
        extension_id: body
        for extension_id, body in candidate["extensions"].items()
        if extension_id not in {AIVS_PROVENANCE_EXTENSION_ID, AIVS_PROVENANCE_1_1_EXTENSION_ID}
    }
    if claims:
        extensions[AIVS_PROVENANCE_EXTENSION_ID] = {
            "extension_type": "property-extension",
            **claims,
        }
    return {**candidate, "modified": to_taxii_timestamp(modified), "extensions": extensions}


async def _file_new_version(
    db: AsyncSession,
    ctx: AuthContext,
    proposal: SubmissionProposal,
    current: tuple[StixObject, Submission],
    *,
    key: AttributionKey,
    now: dt.datetime,
) -> Submission:
    """The draft, through ``create_submission``, so every ingest rule applies.

    Under the same handling and the same anonymity as the version it follows:
    the anonymity of an object's versions is pinned (SF-85).
    """
    stored, previous_submission = current
    new_version = _next_version(stored.raw, proposal.changes, now)
    try:
        return await create_submission(
            db,
            ctx,
            key=key,
            title=previous_submission.title,
            summary=previous_submission.summary,
            tlp=previous_submission.tlp,
            discovery_scope=previous_submission.discovery_scope,
            distribute_anonymously=previous_submission.distribute_anonymously,
            bundle={
                "type": "bundle",
                "id": f"bundle--{uuid.uuid4()}",
                "objects": [new_version],
            },
            filed_for=None,
            via="proposal",
        )
    except (SubmissionError, ValueError) as exc:
        raise ProposalRefusedError(str(exc)) from exc


async def _record_proposer(
    db: AsyncSession,
    proposal_submission: Submission,
    proposal: SubmissionProposal,
    accepted: Submission,
) -> None:
    """Move the stored draft's provenance to 1.1, recording what was proposed and by whom.

    Written after ingest, which refuses 1.1 in any bundle, this one included.
    The proposer is named only when it asked for credit: readers of the
    owner's object are not the proposer's circle (SF-85).
    """
    await db.flush()
    stored = await db.scalar(
        select(StixObject).where(
            StixObject.submission_id == accepted.id,
            StixObject.stix_id == proposal.target_stix_id,
        )
    )
    if stored is None:
        msg = f"submission {accepted.id} filed no version of {proposal.target_stix_id}"
        raise RuntimeError(msg)
    entry: dict[str, Any] = {"properties": sorted(proposal.changes)}
    if not proposal_submission.distribute_anonymously:
        proposer = await submitter_of(db, proposal_submission)
        entry["proposer_ref"] = await submitter_identity_id(db, proposer)
    extensions = dict(stored.raw.get("extensions") or {})
    claims = dict(extensions.pop(AIVS_PROVENANCE_EXTENSION_ID, None) or {})
    extensions[AIVS_PROVENANCE_1_1_EXTENSION_ID] = {
        **claims,
        "extension_type": "property-extension",
        "proposals": [entry],
    }
    stored.raw = {**stored.raw, "extensions": extensions}
