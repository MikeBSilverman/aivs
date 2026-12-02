"""Text documents and their document-only grants (Phase I).

A document is a directed share. Its owner organisation names who may read or
edit it, one organisation or one person at a time, and nobody else learns it
exists: an absent document, a document the caller holds no grant on, and a
principal the owner may not name all answer one way (:class:`DocumentNotFoundError`).

**One door, on the staff login.** The member login is granted nothing on any
document table (``db.grants.MEMBER_GRANTS``), so SQL on the member path cannot
list another firm's documents, owners or titles. Every function here opens its
own staff session for a member caller and decides from the caller's grant, the
3e/3g shape; ``tests/unit/test_staff_session_reach.py`` admits this module.

**Who may read** (:func:`_permission`), judged at every read with ``now``
injected, never by a sweeper:

- the caller's organisation is active, and the caller may read the document's
  TLP at all (an SSO or email session holds to AMBER+STRICT, as for content);
- the person who created it edits it;
- anyone else, the owner organisation's own people included, holds an open
  grant: not revoked, not expired, naming the caller's organisation, or the
  caller as a person who is still active in it -- a grant to a person ends
  when the person leaves, whatever its organisation's grant still allows.

So a draft is its author's until shared, inside its own firm as outside it.
Granting, revoking and archiving are for the owner organisation's editors:
a grantee elsewhere cannot pass the document on.

**Who may be named** (:func:`_may_name`, SF-2): the owner's own organisation,
its own people, and organisations of an allowed type that share an *open*
membership interval with it in an active circle. Anything else -- including a
type added later, a service provider among them, until it is allowed on
purpose -- is refused as the constant not-found. How another firm is *found*
is the instance's choice (``RecipientLookup``, Q43): by the sharing code it
handed over, or, where the ISAC accepts showing circle co-membership, picked
from a list of the firms in that bound. Either way the bound is checked when
the grant is made, so a firm posted directly, past the list, is the same 404.

**Keys.** Each document has its own key (DEK), sealed under the instance key
with the document's id. Every version and comment is sealed under the DEK and
bound to its row (``<document>:<version>``, ``<document>:<comment>``), so a
ciphertext cannot be moved between rows. A DEK lives as long as its document;
one that no longer opens means the whole history is lost, and is reported, not
treated as absent. Bodies are plain text: no stored markup.

**Finishing** (:func:`finish_document`, SF-101) files the document's report
through the ordinary pipeline and closes every grant outside the owner firm;
the report links the finished body, which :func:`read_finished_body` serves to
whoever may read that report, by the server's own link from the document.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import os
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import ColumnElement, Select, and_, exists, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from aivs_schemas.enums import (
    DOCUMENT_TRANSITIONS,
    OPEN_DOCUMENT_STATES,
    TLP,
    DiscoveryScope,
    DocumentPermission,
    DocumentState,
    GrantPrincipal,
    OrgStatus,
    OrgType,
    SubmissionState,
)
from aivs_schemas.extension.builders import format_stix_timestamp
from aivs_schemas.extension.policy import DOCUMENT_REFERENCE_SOURCE
from aivs_server.audit.log import AuditAction, record
from aivs_server.auth.attribution_key import AttributionKey
from aivs_server.auth.context import AuthContext
from aivs_server.auth.policy import (
    can_review_submissions,
    can_write_documents,
    is_active,
    is_org_admin,
    require,
    uses_staff_database,
    within_tlp_ceiling,
)
from aivs_server.auth.secretbox import SecretBox, SecretPurpose
from aivs_server.config import RecipientLookup
from aivs_server.db.engine import get_sessionmaker
from aivs_server.db.models import (
    Circle,
    CircleMembership,
    Document,
    DocumentComment,
    DocumentGrant,
    DocumentRead,
    DocumentVersion,
    Operator,
    Organization,
    OrgSharingCode,
    StixObject,
)
from aivs_server.services.document_reports import unseen_by_caller
from aivs_server.services.submissions import SubmissionError, apply_transition, create_submission
from aivs_server.services.visible import visible_objects

__all__ = [
    "DOCUMENT_GRANTEE_ORG_TYPES",
    "DocumentNotFoundError",
    "DocumentRefusedError",
    "DocumentStaleError",
    "DocumentUnreadableError",
    "DocumentView",
    "FinishedBody",
    "ReportRequest",
    "add_comment",
    "artifact_url",
    "close_for_offboarded",
    "create_document",
    "finish_document",
    "grant_access",
    "list_documents",
    "list_grants",
    "nameable_principals",
    "read_document",
    "read_finished_body",
    "revoke_grant",
    "rotate_sharing_code",
    "save_version",
    "sharing_code_rotated_at",
    "transition_document",
]

MAX_BODY_CHARS: Final[int] = 200_000
MAX_TITLE_CHARS: Final[int] = 300
MAX_COMMENT_CHARS: Final[int] = 4_000
#: Comments one person may write in an hour, as a socket message is bounded.
COMMENTS_PER_HOUR: Final[int] = 60
_HOUR: Final[dt.timedelta] = dt.timedelta(hours=1)
_DEK_BYTES: Final[int] = 32
#: The most objects one report may cite; a report about more is a collection.
MAX_CITED: Final[int] = 200
#: The finished body's route, under ``public_base_url``. The document id is in
#: the query, never the path (SF-47), as every id-addressed read here takes it.
ARTIFACT_PATH: Final[str] = "/api/v1/documents/artifact"

#: Organisation types a document may be shared with, besides the owner's own.
#: An allow-list: a type added later (a service provider, when K adds one) is
#: refused until it is added here deliberately, so documents never become the
#: way round a delegation programme.
DOCUMENT_GRANTEE_ORG_TYPES: Final[frozenset[OrgType]] = frozenset(
    {
        OrgType.GSIB,
        OrgType.SECTION9,
        OrgType.CRIT_INFRA,
        OrgType.VENDOR,
        OrgType.RESEARCHER,
        OrgType.GOVERNMENT,
    }
)

_RANK: Final[dict[DocumentPermission, int]] = {
    DocumentPermission.VIEW: 1,
    DocumentPermission.EDIT: 2,
}


class DocumentNotFoundError(LookupError):
    """No such document, or none the caller may know of: one answer for all."""


class DocumentStaleError(Exception):
    """Saved over a newer version than the one the caller read."""


class DocumentRefusedError(Exception):
    """A caller who may see the document asked for something it may not do.

    Only raised once the caller is known to hold a grant, so its message names
    nothing the caller could not already see.
    """


class DocumentUnreadableError(RuntimeError):
    """The document's key no longer opens: its whole history is lost."""


@dataclass(frozen=True)
class CommentView:
    id: uuid.UUID
    version_number: int
    #: The commenter's firm, or ``None`` with a per-document label such as
    #: "Reader 2" in ``author_org_name`` where the reader may not learn who else
    #: holds the document (SF-106; see ``_shown_author``).
    author_org_id: uuid.UUID | None
    author_org_name: str
    #: The person, shown only to a reader in the document's owning firm (SF-106).
    #: An operator id is opaque but stable across documents, so a grantee at
    #: another firm could tell that two documents' comments came from one person.
    author_operator_id: uuid.UUID | None
    body: str
    created_at: dt.datetime


@dataclass(frozen=True)
class DocumentView:
    id: uuid.UUID
    owner_org_id: uuid.UUID
    owner_name: str
    title: str
    abstract: str | None
    tlp: TLP
    state: DocumentState
    version: int
    version_number: int
    content_sha256: str
    body: str
    permission: DocumentPermission
    comments: tuple[CommentView, ...]


@dataclass(frozen=True)
class ReportRequest:
    """What the finisher states about the report a finish files (SF-101)."""

    #: The finisher's relationship to what the document is about, as on any filing.
    discovery_scope: DiscoveryScope
    #: The ids the report is about. At least one: a STIX report must cite one.
    cited: frozenset[str]
    #: Whether the owner asks to be named. Without it the report is anonymous
    #: (SF-85), and the ISAC's own reports are the ISAC's either way.
    credit: bool


@dataclass(frozen=True)
class FinishedBody:
    body: str
    content_sha256: str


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
# Who may read, and who may be named
# ---------------------------------------------------------------------------
def _open_grant(ctx: AuthContext, now: dt.datetime) -> ColumnElement[bool]:
    """A grant naming the caller that has not been revoked or expired."""
    person = aliased(Operator)
    to_person = and_(
        DocumentGrant.principal_type == GrantPrincipal.OPERATOR,
        DocumentGrant.principal_operator_id == ctx.operator_id,
        exists().where(
            person.id == DocumentGrant.principal_operator_id,
            person.is_active.is_(True),
            person.org_id == ctx.org_id,
        ),
    )
    to_organisation = and_(
        DocumentGrant.principal_type == GrantPrincipal.ORGANIZATION,
        DocumentGrant.principal_org_id == ctx.org_id,
    )
    return and_(
        DocumentGrant.revoked_at.is_(None),
        or_(DocumentGrant.expires_at.is_(None), DocumentGrant.expires_at > now),
        or_(to_organisation, to_person) if ctx.operator_id is not None else to_organisation,
    )


async def _permission(
    db: AsyncSession, ctx: AuthContext, document: Document, *, now: dt.datetime
) -> DocumentPermission | None:
    """What ``ctx`` may do with ``document`` now, or ``None``: then it does not exist for it."""
    if not is_active(ctx) or not within_tlp_ceiling(ctx, document.tlp):
        return None
    if ctx.org_id == document.owner_org_id and ctx.operator_id == document.author_operator_id:
        return DocumentPermission.EDIT
    held = (
        await db.scalars(
            select(DocumentGrant.permission).where(
                DocumentGrant.document_id == document.id, _open_grant(ctx, now)
            )
        )
    ).all()
    return max(held, key=_RANK.__getitem__, default=None)


async def _may_name(
    db: AsyncSession, owner_org_id: uuid.UUID, principal: GrantPrincipal, principal_id: uuid.UUID
) -> bool:
    """Whether the owner may grant to this principal (SF-2), as an allow-list."""
    if principal is GrantPrincipal.OPERATOR:
        person = await db.get(Operator, principal_id)
        return person is not None and person.org_id == owner_org_id and person.is_active
    if principal_id == owner_org_id:
        return True
    in_bound = await db.scalar(
        _firms_in_bound(owner_org_id).where(Organization.id == principal_id).limit(1)
    )
    return in_bound is not None


def _firms_in_bound(owner_org_id: uuid.UUID) -> Select[tuple[Organization]]:
    """The other firms SF-2 lets the owner name, as one query.

    Active, of an allowed type, and holding an open interval in an active
    circle where the owner holds one too. One query, so what a grant is
    checked against and what a list of firms would offer cannot drift apart.
    """
    mine = aliased(CircleMembership)
    theirs = aliased(CircleMembership)
    return (
        select(Organization)
        .join(theirs, theirs.org_id == Organization.id)
        .join(mine, mine.circle_id == theirs.circle_id)
        .join(Circle, Circle.id == theirs.circle_id)
        .where(
            mine.org_id == owner_org_id,
            mine.left_at.is_(None),
            theirs.left_at.is_(None),
            Circle.is_active.is_(True),
            Organization.id != owner_org_id,
            Organization.status == OrgStatus.ACTIVE,
            Organization.org_type.in_(DOCUMENT_GRANTEE_ORG_TYPES),
        )
    )


async def _load(db: AsyncSession, document_id: uuid.UUID, *, for_update: bool) -> Document | None:
    query = select(Document).where(Document.id == document_id)
    if for_update:
        query = query.with_for_update().execution_options(populate_existing=True)
    document: Document | None = await db.scalar(query)
    return document


async def _visible(
    db: AsyncSession,
    ctx: AuthContext,
    document_id: uuid.UUID,
    *,
    at_least: DocumentPermission,
    now: dt.datetime,
    for_update: bool,
) -> tuple[Document, DocumentPermission]:
    """The document and the caller's permission on it, or the one not-found."""
    document = await _load(db, document_id, for_update=for_update)
    if document is None:
        raise DocumentNotFoundError
    permission = await _permission(db, ctx, document, now=now)
    if permission is None or _RANK[permission] < _RANK[at_least]:
        raise DocumentNotFoundError
    return document, permission


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------
def _new_key(box: SecretBox, document_id: uuid.UUID) -> tuple[bytes, bytes]:
    """A fresh DEK and its sealed form, bound to the document's id."""
    dek = os.urandom(_DEK_BYTES)
    sealed = box.seal(
        base64.b64encode(dek).decode("ascii"),
        purpose=SecretPurpose.DOCUMENT_KEY,
        subject=document_id,
    )
    return dek, sealed


def _content_box(box: SecretBox, document: Document) -> SecretBox:
    """The box keyed by the document's DEK; a DEK that does not open loses the history."""
    opened = box.unseal(
        document.dek_sealed, purpose=SecretPurpose.DOCUMENT_KEY, subject=document.id
    )
    if opened is None:
        msg = str(document.id)
        raise DocumentUnreadableError(msg)
    return SecretBox(active=base64.b64decode(opened), algorithm=box.algorithm)


def _sha256(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------
def _person(ctx: AuthContext) -> uuid.UUID:
    """Documents are written by people: a certificate alone reads, never writes."""
    if ctx.operator_id is None:
        msg = "documents are written by a signed-in person"
        raise DocumentRefusedError(msg)
    return ctx.operator_id


def _bounded(text: str, limit: int, what: str) -> str:
    if not text.strip():
        msg = f"the {what} is empty"
        raise DocumentRefusedError(msg)
    if len(text) > limit:
        msg = f"the {what} is longer than {limit} characters"
        raise DocumentRefusedError(msg)
    return text


async def create_document(
    session: AsyncSession,
    ctx: AuthContext,
    *,
    box: SecretBox,
    title: str,
    abstract: str | None,
    tlp: TLP,
    body: str,
    now: dt.datetime,
) -> uuid.UUID:
    """A new draft owned by the caller's organisation, with its first version."""
    author = _person(ctx)
    if not is_active(ctx) or not within_tlp_ceiling(ctx, tlp):
        msg = f"a {tlp.value} document cannot be written from this session"
        raise DocumentRefusedError(msg)
    document_id = uuid.uuid4()
    dek, sealed = _new_key(box, document_id)
    async with _staff(session, ctx) as db:
        db.add(
            Document(
                id=document_id,
                owner_org_id=ctx.org_id,
                author_operator_id=author,
                state=DocumentState.DRAFT,
                tlp=tlp,
                title=_bounded(title, MAX_TITLE_CHARS, "title"),
                abstract=abstract,
                dek_sealed=sealed,
                version=1,
                created_at=now,
                updated_at=now,
            )
        )
        await db.flush()
        content = SecretBox(active=dek, algorithm=box.algorithm)
        _add_version(
            db,
            content,
            document_id=document_id,
            number=1,
            body=_bounded(body, MAX_BODY_CHARS, "body"),
            author=author,
        )
        await _audit(db, ctx, AuditAction.DOCUMENT_CREATED, document_id, {"tlp": tlp.value})
    return document_id


def _add_version(
    db: AsyncSession,
    content: SecretBox,
    *,
    document_id: uuid.UUID,
    number: int,
    body: str,
    author: uuid.UUID,
) -> None:
    db.add(
        DocumentVersion(
            document_id=document_id,
            number=number,
            content_sha256=_sha256(body),
            body_sealed=content.seal(
                body,
                purpose=SecretPurpose.DOCUMENT_VERSION,
                subject=f"{document_id}:{number}",
            ),
            author_operator_id=author,
        )
    )


async def save_version(
    session: AsyncSession,
    ctx: AuthContext,
    document_id: uuid.UUID,
    *,
    box: SecretBox,
    body: str,
    expected_version: int,
    now: dt.datetime,
) -> int:
    """A new version from an editor who read the latest one; else ``DocumentStaleError``."""
    author = _person(ctx)
    async with _staff(session, ctx) as db:
        document, _held = await _visible(
            db, ctx, document_id, at_least=DocumentPermission.EDIT, now=now, for_update=True
        )
        _require_open(document)
        if document.version != expected_version:
            raise DocumentStaleError
        number = await _latest_number(db, document_id) + 1
        _add_version(
            db,
            _content_box(box, document),
            document_id=document_id,
            number=number,
            body=_bounded(body, MAX_BODY_CHARS, "body"),
            author=author,
        )
        document.version += 1
        document.updated_at = now
        await _audit(db, ctx, AuditAction.DOCUMENT_VERSION_SAVED, document_id, {"number": number})
    return number


def _require_open(document: Document) -> None:
    if document.state not in OPEN_DOCUMENT_STATES:
        msg = f"the document is {document.state.value}; it no longer changes"
        raise DocumentRefusedError(msg)


async def _latest_number(db: AsyncSession, document_id: uuid.UUID) -> int:
    latest = await db.scalar(
        select(func.max(DocumentVersion.number)).where(DocumentVersion.document_id == document_id)
    )
    return int(latest or 0)


async def add_comment(
    session: AsyncSession,
    ctx: AuthContext,
    document_id: uuid.UUID,
    *,
    box: SecretBox,
    version_number: int,
    body: str,
    now: dt.datetime,
) -> uuid.UUID:
    """A comment from anyone who may read the document, bounded in size and rate."""
    author = _person(ctx)
    comment_id = uuid.uuid4()
    async with _staff(session, ctx) as db:
        document, _held = await _visible(
            db, ctx, document_id, at_least=DocumentPermission.VIEW, now=now, for_update=False
        )
        _require_open(document)
        if not 1 <= version_number <= await _latest_number(db, document_id):
            msg = "there is no such version to comment on"
            raise DocumentRefusedError(msg)
        if await _comments_this_hour(db, author, now=now) >= COMMENTS_PER_HOUR:
            msg = "too many comments in the last hour; try again later"
            raise DocumentRefusedError(msg)
        db.add(
            DocumentComment(
                id=comment_id,
                document_id=document_id,
                version_number=version_number,
                body_sealed=_content_box(box, document).seal(
                    _bounded(body, MAX_COMMENT_CHARS, "comment"),
                    purpose=SecretPurpose.DOCUMENT_COMMENT,
                    subject=f"{document_id}:{comment_id}",
                ),
                author_operator_id=author,
                created_at=now,
            )
        )
        await _audit(db, ctx, AuditAction.DOCUMENT_COMMENTED, document_id, {})
    return comment_id


async def _comments_this_hour(db: AsyncSession, author: uuid.UUID, *, now: dt.datetime) -> int:
    count = await db.scalar(
        select(func.count())
        .select_from(DocumentComment)
        .where(
            DocumentComment.author_operator_id == author, DocumentComment.created_at > now - _HOUR
        )
    )
    return int(count or 0)


async def grant_access(
    session: AsyncSession,
    ctx: AuthContext,
    document_id: uuid.UUID,
    *,
    principal: GrantPrincipal,
    principal_id: uuid.UUID | None,
    sharing_code: str | None,
    lookup: RecipientLookup,
    permission: DocumentPermission,
    expires_at: dt.datetime | None,
    now: dt.datetime,
) -> uuid.UUID:
    """Share the document with one principal the owner may name; else the one not-found.

    Only the owner organisation's editors grant: a grantee elsewhere cannot
    pass the document on, so no grant ever reaches past the owner's choice.
    Inside its own firm the owner names by id. Another firm it names by the
    sharing code that firm handed over (its consent to be found), or, where
    the instance offers the picker, by id; SF-2's bound applies either way.
    """
    granter = _person(ctx)
    async with _staff(session, ctx) as db:
        document, _held = await _visible(
            db, ctx, document_id, at_least=DocumentPermission.EDIT, now=now, for_update=True
        )
        if ctx.org_id != document.owner_org_id:
            raise DocumentNotFoundError
        _require_open(document)
        named = await _named(
            db,
            owner_org_id=document.owner_org_id,
            principal=principal,
            principal_id=principal_id,
            sharing_code=sharing_code,
            lookup=lookup,
        )
        if named is None or not await _may_name(db, document.owner_org_id, principal, named):
            raise DocumentNotFoundError
        if expires_at is not None and expires_at <= now:
            msg = "a grant cannot expire in the past"
            raise DocumentRefusedError(msg)
        grant = DocumentGrant(
            id=uuid.uuid4(),
            document_id=document_id,
            principal_type=principal,
            principal_org_id=named if principal is GrantPrincipal.ORGANIZATION else None,
            principal_operator_id=named if principal is GrantPrincipal.OPERATOR else None,
            permission=permission,
            expires_at=expires_at,
            granted_by_operator_id=granter,
            created_at=now,
        )
        db.add(grant)
        details = {"principal_type": principal.value, "permission": permission.value}
        await _audit(db, ctx, AuditAction.DOCUMENT_GRANTED, document_id, details)
    return grant.id


async def _named(
    db: AsyncSession,
    *,
    owner_org_id: uuid.UUID,
    principal: GrantPrincipal,
    principal_id: uuid.UUID | None,
    sharing_code: str | None,
    lookup: RecipientLookup,
) -> uuid.UUID | None:
    """The principal a grant names: by id within the owner's firm; beyond it by
    code, or by id where the instance offers the picker."""
    if sharing_code is not None:
        if principal is not GrantPrincipal.ORGANIZATION or principal_id is not None:
            return None
        return await _resolve_sharing_code(db, sharing_code)
    is_other_firm = principal is GrantPrincipal.ORGANIZATION and principal_id != owner_org_id
    if is_other_firm and lookup is not RecipientLookup.PICKER:
        return None
    return principal_id


# ---------------------------------------------------------------------------
# Sharing codes
# ---------------------------------------------------------------------------
SHARING_CODE_PREFIX: Final[str] = "AIVS-SHARE-"
_SHARING_CODE_BYTES: Final[int] = 20


def _code_digest(code: str) -> str:
    return hashlib.sha256(code.strip().upper().encode("utf-8")).hexdigest()


async def _resolve_sharing_code(db: AsyncSession, code: str) -> uuid.UUID | None:
    """The firm a sharing code belongs to, or ``None``: a wrong code says nothing more."""
    digest = _code_digest(code)
    row = await db.scalar(select(OrgSharingCode).where(OrgSharingCode.code_sha256 == digest))
    if row is None or not hmac.compare_digest(row.code_sha256, digest):
        return None
    return row.org_id


async def rotate_sharing_code(session: AsyncSession, ctx: AuthContext, *, now: dt.datetime) -> str:
    """A new sharing code for the caller's firm, shown this once; the old one stops working.

    The firm's own org admins only. Grants already made with the old code stand:
    the owner has already shared.
    """
    require(is_org_admin(ctx) and ctx.operator_id is not None, "sharing_code_requires_org_admin")
    rotator = _person(ctx)
    code = SHARING_CODE_PREFIX + base64.b32encode(os.urandom(_SHARING_CODE_BYTES)).decode(
        "ascii"
    ).rstrip("=")
    async with _staff(session, ctx) as db:
        row = await db.get(OrgSharingCode, ctx.org_id, with_for_update=True, populate_existing=True)
        if row is None:
            row = OrgSharingCode(org_id=ctx.org_id)
            db.add(row)
        row.code_sha256 = _code_digest(code)
        row.rotated_at = now
        row.rotated_by_operator_id = rotator
        await record(
            db,
            action=AuditAction.ORG_SHARING_CODE_ROTATED,
            ctx=ctx,
            org_id=ctx.org_id,
            resource_type="organization",
            resource_id=str(ctx.org_id),
            details={},
        )
    return code


async def sharing_code_rotated_at(session: AsyncSession, ctx: AuthContext) -> dt.datetime | None:
    """When the caller's firm last rotated its code, to its org admins.

    The code itself is never shown again: only its hash is kept.
    """
    require(is_org_admin(ctx), "sharing_code_requires_org_admin")
    async with _staff(session, ctx) as db:
        row = await db.get(OrgSharingCode, ctx.org_id)
        return row.rotated_at if row is not None else None


async def revoke_grant(
    session: AsyncSession,
    ctx: AuthContext,
    document_id: uuid.UUID,
    grant_id: uuid.UUID,
    *,
    now: dt.datetime,
) -> None:
    """End one grant on a document the caller's organisation owns."""
    remover = _person(ctx)
    async with _staff(session, ctx) as db:
        document, _held = await _visible(
            db, ctx, document_id, at_least=DocumentPermission.EDIT, now=now, for_update=True
        )
        if ctx.org_id != document.owner_org_id:
            raise DocumentNotFoundError
        grant = await db.scalar(
            select(DocumentGrant)
            .where(DocumentGrant.id == grant_id, DocumentGrant.document_id == document_id)
            .with_for_update()
        )
        if grant is None or grant.revoked_at is not None:
            raise DocumentNotFoundError
        grant.revoked_at = now
        grant.revoked_by = str(remover)
        await _audit(db, ctx, AuditAction.DOCUMENT_GRANT_REVOKED, document_id, {})


async def transition_document(
    session: AsyncSession,
    ctx: AuthContext,
    document_id: uuid.UUID,
    *,
    to: DocumentState,
    now: dt.datetime,
) -> None:
    """Move a document along its machine. Archiving is the owner's; finishing is built in I3."""
    _person(ctx)
    async with _staff(session, ctx) as db:
        document, _held = await _visible(
            db, ctx, document_id, at_least=DocumentPermission.EDIT, now=now, for_update=True
        )
        if to not in DOCUMENT_TRANSITIONS[document.state]:
            msg = f"a {document.state.value} document cannot become {to.value}"
            raise DocumentRefusedError(msg)
        if to is DocumentState.FINISHED:
            msg = "a document is finished with its report: use finish, which files it for review"
            raise DocumentRefusedError(msg)
        if to is DocumentState.ARCHIVED and ctx.org_id != document.owner_org_id:
            msg = "only the owner archives a document"
            raise DocumentRefusedError(msg)
        details = {"from": document.state.value, "to": to.value}
        document.state = to
        document.version += 1
        document.updated_at = now
        await _audit(db, ctx, AuditAction.DOCUMENT_TRANSITIONED, document_id, details)


# ---------------------------------------------------------------------------
# Finishing: the report (SF-101)
# ---------------------------------------------------------------------------
def artifact_url(public_base_url: str, document_id: uuid.UUID) -> str:
    """Where a finished document's body is fetched, on this instance."""
    return f"{public_base_url.rstrip('/')}{ARTIFACT_PATH}?id={document_id}"


async def finish_document(
    session: AsyncSession,
    ctx: AuthContext,
    document_id: uuid.UUID,
    *,
    report: ReportRequest,
    key: AttributionKey,
    public_base_url: str,
    now: dt.datetime,
) -> uuid.UUID:
    """Finish a document: file its report for the ISAC's review, and close every
    grant outside the owner. Returns the report's submission id.

    One transaction, under the document's row lock, so a second finish waits
    and is then refused as finished; the link's unique constraint backs that
    up as a stale write. The report is an ordinary filing in the owner's name
    (``create_submission``), submitted, and accepted only by an editor's
    validate, which checks its citations again from the owner's view then.
    """
    _person(ctx)
    async with _staff(session, ctx) as db:
        document, _held = await _visible(
            db, ctx, document_id, at_least=DocumentPermission.EDIT, now=now, for_update=True
        )
        _require_finishable(ctx, document)
        await _require_citable(db, ctx, report.cited, now=now)
        version = await _version(db, document_id, None)
        link = _document_reference(artifact_url(public_base_url, document_id), version)
        submission_id = await _file_report(db, ctx, document, report, link, key=key, now=now)
        closed = await _close_grants_outside_owner(db, document, now=now)
        details = {"from": document.state.value, "to": DocumentState.FINISHED.value}
        document.state = DocumentState.FINISHED
        document.report_submission_id = submission_id
        document.finished_version_number = version.number
        document.version += 1
        document.updated_at = now
        await _flush_link(db)
        await _audit(
            db,
            ctx,
            AuditAction.DOCUMENT_TRANSITIONED,
            document_id,
            {**details, "version": version.number, "grants_closed": closed},
        )
    return submission_id


def _require_finishable(ctx: AuthContext, document: Document) -> None:
    if DocumentState.FINISHED not in DOCUMENT_TRANSITIONS[document.state]:
        msg = f"a {document.state.value} document cannot become finished"
        raise DocumentRefusedError(msg)
    if ctx.org_id != document.owner_org_id:
        msg = "only the owner finishes a document"
        raise DocumentRefusedError(msg)


async def _require_citable(
    db: AsyncSession, ctx: AuthContext, cited: frozenset[str], *, now: dt.datetime
) -> None:
    """At least one id, each one the finisher can read or filed: unseen ids are
    named back as given, with no word on why (absent and invisible alike)."""
    if not cited:
        msg = "a report cites at least one object: name what the document is about"
        raise DocumentRefusedError(msg)
    if len(cited) > MAX_CITED:
        msg = f"a report cites at most {MAX_CITED} objects"
        raise DocumentRefusedError(msg)
    unseen = await unseen_by_caller(db, ctx, set(cited), now=now)
    if unseen:
        msg = f"these are not objects you can read: {', '.join(unseen)}"
        raise DocumentRefusedError(msg)


def _document_reference(url: str, version: DocumentVersion) -> dict[str, object]:
    return {
        "source_name": DOCUMENT_REFERENCE_SOURCE,
        "description": f"the finished document, version {version.number}",
        "url": url,
        "hashes": {"SHA-256": version.content_sha256},
    }


def _report_bundle(document: Document, cited: frozenset[str], now: dt.datetime) -> dict[str, Any]:
    stamp = format_stix_timestamp(now)
    report: dict[str, Any] = {
        "type": "report",
        "spec_version": "2.1",
        "id": f"report--{uuid.uuid4()}",
        "created": stamp,
        "modified": stamp,
        "published": stamp,
        "name": document.title,
        "object_refs": sorted(cited),
    }
    if document.abstract:
        report["description"] = document.abstract
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": [report]}


async def _file_report(
    db: AsyncSession,
    ctx: AuthContext,
    document: Document,
    report: ReportRequest,
    link: dict[str, object],
    *,
    key: AttributionKey,
    now: dt.datetime,
) -> uuid.UUID:
    """File the report and submit it, every ingest rule applying as to any filing.

    The link is written onto the stored report after ingest: type policy
    refuses it in any bundle, this one included, so only this path writes one.
    """
    try:
        submission = await create_submission(
            db,
            ctx,
            key=key,
            title=document.title,
            summary=document.abstract,
            tlp=document.tlp,
            discovery_scope=report.discovery_scope,
            # Nothing asked is anonymous; credit asks to be named (``resolve_anonymity``).
            distribute_anonymously=False if report.credit else None,
            bundle=_report_bundle(document, report.cited, now),
            filed_for=None,
            via="document",
        )
        await _link_report(db, submission.id, link)
        await apply_transition(
            db, ctx, submission, SubmissionState.SUBMITTED, key=key, reason="document finished"
        )
    except (SubmissionError, ValueError) as exc:
        raise DocumentRefusedError(str(exc)) from exc
    return submission.id


async def _link_report(db: AsyncSession, submission_id: uuid.UUID, link: dict[str, object]) -> None:
    await db.flush()
    stored = await db.scalar(
        select(StixObject).where(
            StixObject.submission_id == submission_id, StixObject.type == "report"
        )
    )
    if stored is None:
        msg = f"submission {submission_id} filed no report to link"
        raise RuntimeError(msg)
    stored.raw = {**stored.raw, "external_references": [link]}


async def _close_grants_outside_owner(
    db: AsyncSession, document: Document, *, now: dt.datetime
) -> int:
    """End every grant naming anyone but the owner firm and its people. The
    report is how the document reaches anyone else from now on."""
    own_people = select(Operator.id).where(Operator.org_id == document.owner_org_id)
    outside = or_(
        and_(
            DocumentGrant.principal_type == GrantPrincipal.ORGANIZATION,
            DocumentGrant.principal_org_id != document.owner_org_id,
        ),
        and_(
            DocumentGrant.principal_type == GrantPrincipal.OPERATOR,
            DocumentGrant.principal_operator_id.not_in(own_people),
        ),
    )
    grants = (
        await db.scalars(
            select(DocumentGrant)
            .where(
                DocumentGrant.document_id == document.id,
                DocumentGrant.revoked_at.is_(None),
                outside,
            )
            .with_for_update()
        )
    ).all()
    for grant in grants:
        grant.revoked_at = now
        grant.revoked_by = "finished"
    return len(grants)


async def _flush_link(db: AsyncSession) -> None:
    """Write the link; one already written is a finish that got there first."""
    try:
        await db.flush()
    except IntegrityError as exc:
        raise DocumentStaleError from exc


async def read_finished_body(
    session: AsyncSession,
    ctx: AuthContext,
    document_id: uuid.UUID,
    *,
    box: SecretBox,
    now: dt.datetime,
) -> FinishedBody:
    """The finished version's body, for whoever may read its report; a receipt is written.

    Authorised by the server's own link from the document to its report, never
    by anything a bundle says. Absent, unfinished and not readable are one
    :class:`DocumentNotFoundError`.
    """
    async with _staff(session, ctx) as db:
        document = await _load(db, document_id, for_update=False)
        if document is None or document.report_submission_id is None:
            raise DocumentNotFoundError
        if not await _may_fetch_finished(db, ctx, document, now=now):
            raise DocumentNotFoundError
        number = document.finished_version_number
        version = await _version(db, document_id, number)
        body = _content_box(box, document).unseal(
            version.body_sealed,
            purpose=SecretPurpose.DOCUMENT_VERSION,
            subject=f"{document_id}:{version.number}",
        )
        if body is None:
            msg = f"{document_id}:{version.number}"
            raise DocumentUnreadableError(msg)
        db.add(
            DocumentRead(
                document_id=document_id,
                version_number=version.number,
                org_id=ctx.org_id,
                operator_id=ctx.operator_id,
                read_at=now,
            )
        )
        return FinishedBody(body=body, content_sha256=version.content_sha256)


async def _may_fetch_finished(
    db: AsyncSession, ctx: AuthContext, document: Document, *, now: dt.datetime
) -> bool:
    """Who may fetch a finished body: whoever may read the report it is linked
    from (the ISAC's reviewers, who validate it, among them), and whoever
    still holds the document itself."""
    if not is_active(ctx):
        return False
    if can_review_submissions(ctx):
        return True
    if await _permission(db, ctx, document, now=now) is not None:
        return True
    report_readable = visible_objects(ctx, now).where(
        StixObject.submission_id == document.report_submission_id
    )
    return bool(await db.scalar(select(report_readable.exists())))


# ---------------------------------------------------------------------------
# The read
# ---------------------------------------------------------------------------
async def read_document(
    session: AsyncSession,
    ctx: AuthContext,
    document_id: uuid.UUID,
    *,
    box: SecretBox,
    now: dt.datetime,
    version_number: int | None,
) -> DocumentView:
    """The document as the caller may read it, with a receipt written for the read."""
    async with _staff(session, ctx) as db:
        document, permission = await _visible(
            db, ctx, document_id, at_least=DocumentPermission.VIEW, now=now, for_update=False
        )
        content = _content_box(box, document)
        version = await _version(db, document_id, version_number)
        body = content.unseal(
            version.body_sealed,
            purpose=SecretPurpose.DOCUMENT_VERSION,
            subject=f"{document_id}:{version.number}",
        )
        if body is None:
            msg = f"{document_id}:{version.number}"
            raise DocumentUnreadableError(msg)
        comments = await _comments(
            db, content, document, reader=_comment_reader(ctx, document, permission)
        )
        owner = await db.get(Organization, document.owner_org_id)
        db.add(
            DocumentRead(
                document_id=document_id,
                version_number=version.number,
                org_id=ctx.org_id,
                operator_id=ctx.operator_id,
                read_at=now,
            )
        )
        return DocumentView(
            id=document.id,
            owner_org_id=document.owner_org_id,
            owner_name=owner.name if owner is not None else "",
            title=document.title,
            abstract=document.abstract,
            tlp=document.tlp,
            state=document.state,
            version=document.version,
            version_number=version.number,
            content_sha256=version.content_sha256,
            body=body,
            permission=permission,
            comments=comments,
        )


async def _version(db: AsyncSession, document_id: uuid.UUID, number: int | None) -> DocumentVersion:
    query = select(DocumentVersion).where(DocumentVersion.document_id == document_id)
    if number is None:
        query = query.order_by(DocumentVersion.number.desc()).limit(1)
    else:
        query = query.where(DocumentVersion.number == number)
    version: DocumentVersion | None = await db.scalar(query)
    if version is None:
        raise DocumentNotFoundError
    return version


@dataclass(frozen=True)
class _CommentReader:
    """Who is reading a document's comments, as far as naming authors goes."""

    org_id: uuid.UUID | None
    #: In the owning firm: every comment names its person.
    is_owner_firm: bool
    #: May list the document's grants (the owning firm's editors, as
    #: ``list_grants``): every comment names its firm.
    sees_grantees: bool


@dataclass(frozen=True)
class _ShownAuthor:
    org_id: uuid.UUID | None
    org_name: str
    operator_id: uuid.UUID | None


def _comment_reader(
    ctx: AuthContext, document: Document, permission: DocumentPermission
) -> _CommentReader:
    is_owner_firm = ctx.org_id == document.owner_org_id
    return _CommentReader(
        org_id=ctx.org_id,
        is_owner_firm=is_owner_firm,
        sees_grantees=is_owner_firm and permission is DocumentPermission.EDIT,
    )


def _reader_labels(
    owner_org_id: uuid.UUID, author_orgs: Sequence[uuid.UUID]
) -> dict[uuid.UUID, str]:
    """A "Reader N" label for each commenting firm but the owner, by first comment.

    The order is the document's own, so a label is stable within it and says
    nothing across documents; every reader gets the same numbering, so two
    grantees comparing notes agree on who "Reader 2" is without learning who.
    """
    firsts = list(dict.fromkeys(org for org in author_orgs if org != owner_org_id))
    return {org: f"Reader {number}" for number, org in enumerate(firsts, start=1)}


def _shown_author(
    reader: _CommentReader,
    *,
    owner_org_id: uuid.UUID,
    org_id: uuid.UUID,
    org_name: str,
    operator_id: uuid.UUID,
    label: str | None,
) -> _ShownAuthor:
    """How one comment names its author to this reader (SF-106).

    Only the owning firm's editors may know who else holds the document, so to
    anyone else a third firm is a label. Every grantee knows whose document it
    is, and who it is itself, so those two firms are named. The person is named
    only within the owning firm, and never beside a label: an operator id is
    stable across documents, so it would link "Reader 1" here to a label there.
    """
    if reader.sees_grantees or org_id in {owner_org_id, reader.org_id} or label is None:
        person = operator_id if reader.is_owner_firm else None
        return _ShownAuthor(org_id=org_id, org_name=org_name, operator_id=person)
    return _ShownAuthor(org_id=None, org_name=label, operator_id=None)


async def _comments(
    db: AsyncSession, content: SecretBox, document: Document, *, reader: _CommentReader
) -> tuple[CommentView, ...]:
    """The document's comments, each naming its author as far as the reader may see."""
    rows = (
        await db.execute(
            select(DocumentComment, Organization.id, Organization.name)
            .join(Operator, Operator.id == DocumentComment.author_operator_id)
            .join(Organization, Organization.id == Operator.org_id)
            .where(DocumentComment.document_id == document.id)
            .order_by(DocumentComment.created_at, DocumentComment.id)
        )
    ).all()
    labels = _reader_labels(document.owner_org_id, [org_id for _row, org_id, _name in rows])
    views = []
    for row, author_org_id, author_org_name in rows:
        shown = _shown_author(
            reader,
            owner_org_id=document.owner_org_id,
            org_id=author_org_id,
            org_name=author_org_name,
            operator_id=row.author_operator_id,
            label=labels.get(author_org_id),
        )
        views.append(_comment_view(content, document.id, row, shown))
    return tuple(views)


def _comment_view(
    content: SecretBox, document_id: uuid.UUID, row: DocumentComment, shown: _ShownAuthor
) -> CommentView:
    body = content.unseal(
        row.body_sealed,
        purpose=SecretPurpose.DOCUMENT_COMMENT,
        subject=f"{document_id}:{row.id}",
    )
    if body is None:
        msg = f"{document_id}:{row.id}"
        raise DocumentUnreadableError(msg)
    return CommentView(
        id=row.id,
        version_number=row.version_number,
        author_org_id=shown.org_id,
        author_org_name=shown.org_name,
        author_operator_id=shown.operator_id,
        body=body,
        created_at=row.created_at,
    )


# ---------------------------------------------------------------------------
# Listings
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class DocumentSummary:
    id: uuid.UUID
    title: str
    state: DocumentState
    tlp: TLP
    owner_name: str
    permission: DocumentPermission
    updated_at: dt.datetime


@dataclass(frozen=True)
class GrantView:
    id: uuid.UUID
    principal_type: GrantPrincipal
    principal_id: uuid.UUID
    principal_name: str
    permission: DocumentPermission
    expires_at: dt.datetime | None
    revoked_at: dt.datetime | None


async def list_documents(
    session: AsyncSession, ctx: AuthContext, *, now: dt.datetime
) -> list[DocumentSummary]:
    """The documents the caller may read: its own drafts and those shared with it, newest first."""
    if not is_active(ctx):
        return []
    own = and_(Document.owner_org_id == ctx.org_id, Document.author_operator_id == ctx.operator_id)
    shared = exists().where(DocumentGrant.document_id == Document.id, _open_grant(ctx, now))
    async with _staff(session, ctx) as db:
        candidates = (
            await db.scalars(
                select(Document)
                .where(or_(own, shared) if ctx.operator_id is not None else shared)
                .order_by(Document.updated_at.desc(), Document.id)
            )
        ).all()
        summaries = []
        for document in candidates:
            permission = await _permission(db, ctx, document, now=now)
            if permission is None:
                continue
            owner = await db.get(Organization, document.owner_org_id)
            summaries.append(
                DocumentSummary(
                    document.id,
                    document.title,
                    document.state,
                    document.tlp,
                    owner.name if owner is not None else "",
                    permission,
                    document.updated_at,
                )
            )
        return summaries


async def list_grants(
    session: AsyncSession, ctx: AuthContext, document_id: uuid.UUID, *, now: dt.datetime
) -> list[GrantView]:
    """A document's grants, open and closed, to the owner firm's editors alone."""
    async with _staff(session, ctx) as db:
        document, _held = await _visible(
            db, ctx, document_id, at_least=DocumentPermission.EDIT, now=now, for_update=False
        )
        if ctx.org_id != document.owner_org_id:
            raise DocumentNotFoundError
        grants = (
            await db.scalars(
                select(DocumentGrant)
                .where(DocumentGrant.document_id == document_id)
                .order_by(DocumentGrant.created_at, DocumentGrant.id)
            )
        ).all()
        return [await _grant_view(db, grant) for grant in grants]


async def _grant_view(db: AsyncSession, grant: DocumentGrant) -> GrantView:
    if grant.principal_type is GrantPrincipal.OPERATOR:
        principal_id = grant.principal_operator_id
        person = await db.get(Operator, principal_id)
        name = person.display_name if person is not None else ""
    else:
        principal_id = grant.principal_org_id
        organisation = await db.get(Organization, principal_id)
        name = organisation.name if organisation is not None else ""
    if principal_id is None:  # pragma: no cover - the one_principal constraint forbids it
        raise DocumentNotFoundError
    return GrantView(
        grant.id,
        grant.principal_type,
        principal_id,
        name,
        grant.permission,
        grant.expires_at,
        grant.revoked_at,
    )


async def nameable_principals(
    session: AsyncSession, ctx: AuthContext, *, lookup: RecipientLookup
) -> list[tuple[GrantPrincipal, uuid.UUID, str]]:
    """Whom the caller may pick to share with: its firm, its active people, and,
    where the instance offers the picker, the other firms in SF-2's bound.

    Read staff side because the member login holds nothing on ``operators``.
    Other firms only under the picker: listing them shows the circle
    membership graph, a protected asset, and the ISAC chose to show it (R40).
    """
    if not can_write_documents(ctx):
        return []
    async with _staff(session, ctx) as db:
        named = await _own_firm(db, ctx)
        if lookup is RecipientLookup.PICKER:
            firms = await db.scalars(
                _firms_in_bound(ctx.org_id).distinct().order_by(Organization.name, Organization.id)
            )
            named.extend((GrantPrincipal.ORGANIZATION, firm.id, firm.name) for firm in firms)
        return named


async def _own_firm(
    db: AsyncSession, ctx: AuthContext
) -> list[tuple[GrantPrincipal, uuid.UUID, str]]:
    firm = await db.get(Organization, ctx.org_id)
    people = (
        await db.scalars(
            select(Operator)
            .where(Operator.org_id == ctx.org_id, Operator.is_active.is_(True))
            .order_by(Operator.display_name, Operator.id)
        )
    ).all()
    named: list[tuple[GrantPrincipal, uuid.UUID, str]] = []
    if firm is not None:
        named.append((GrantPrincipal.ORGANIZATION, firm.id, f"{firm.name} (everyone)"))
    named.extend(
        (GrantPrincipal.OPERATOR, person.id, person.display_name)
        for person in people
        if person.id != ctx.operator_id
    )
    return named


# ---------------------------------------------------------------------------
# Offboarding
# ---------------------------------------------------------------------------
async def close_for_offboarded(
    session: AsyncSession, org_id: uuid.UUID, *, now: dt.datetime
) -> int:
    """An organisation has left: its documents are archived and every grant touching it ends.

    Archived, not deleted: a document is content its grantees received, kept
    like any content (``docs/data-inventory.md``). Every grant on its
    documents, and every grant naming it or one of its people, is revoked by
    ``offboarded``. Returns how many grants were closed. On the caller's
    session, which offboarding holds on the staff login.
    """
    owned = select(Document.id).where(Document.owner_org_id == org_id)
    its_people = select(Operator.id).where(Operator.org_id == org_id)
    grants = (
        await session.scalars(
            select(DocumentGrant)
            .where(
                DocumentGrant.revoked_at.is_(None),
                or_(
                    DocumentGrant.document_id.in_(owned),
                    DocumentGrant.principal_org_id == org_id,
                    DocumentGrant.principal_operator_id.in_(its_people),
                ),
            )
            .with_for_update()
        )
    ).all()
    for grant in grants:
        grant.revoked_at = now
        grant.revoked_by = "offboarded"
    documents = (
        await session.scalars(
            select(Document)
            .where(Document.owner_org_id == org_id, Document.state != DocumentState.ARCHIVED)
            .with_for_update()
        )
    ).all()
    for document in documents:
        document.state = DocumentState.ARCHIVED
        document.updated_at = now
    return len(grants)


async def _audit(
    db: AsyncSession,
    ctx: AuthContext,
    action: str,
    document_id: uuid.UUID,
    details: Mapping[str, object],
) -> None:
    await record(
        db,
        action=action,
        ctx=ctx,
        org_id=ctx.org_id,
        resource_type="document",
        resource_id=str(document_id),
        details=details,
    )
