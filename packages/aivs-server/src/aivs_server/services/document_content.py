"""What a document is made of, apart from who may reach it (SF-101, SF-106).

``services.documents`` is the one door to documents: every function there opens
the staff session and decides from the caller's grant. What is here takes no
session and decides no access, so it can be read and tested without either:
the shapes a read returns, the document's key and the box it opens, how a
comment names its author to a reader who has already been let in, and the
report bundle a finish files.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from aivs_schemas.enums import TLP, DocumentPermission, DocumentState, GrantPrincipal
from aivs_schemas.extension.builders import format_stix_timestamp
from aivs_schemas.extension.policy import DOCUMENT_REFERENCE_SOURCE
from aivs_server.auth.context import AuthContext
from aivs_server.auth.secretbox import SecretBox, SecretPurpose
from aivs_server.db.models import Document, DocumentComment, DocumentVersion

__all__ = [
    "CommentReader",
    "CommentView",
    "DocumentSummary",
    "DocumentUnreadableError",
    "DocumentView",
    "FinishedBody",
    "GrantView",
    "ShownAuthor",
    "body_sha256",
    "comment_reader",
    "comment_view",
    "content_box",
    "document_reference",
    "new_document_key",
    "reader_labels",
    "report_bundle",
    "shown_author",
]


class DocumentUnreadableError(RuntimeError):
    """The document's key no longer opens: its whole history is lost."""


@dataclass(frozen=True)
class CommentView:
    id: uuid.UUID
    version_number: int
    #: The commenter's firm, or ``None`` with a per-document label such as
    #: "Reader 2" in ``author_org_name`` where the reader may not learn who else
    #: holds the document (SF-106; see ``shown_author``).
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
class FinishedBody:
    body: str
    content_sha256: str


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


_DEK_BYTES: Final[int] = 32


def new_document_key(box: SecretBox, document_id: uuid.UUID) -> tuple[bytes, bytes]:
    """A fresh DEK and its sealed form, bound to the document's id."""
    dek = os.urandom(_DEK_BYTES)
    sealed = box.seal(
        base64.b64encode(dek).decode("ascii"),
        purpose=SecretPurpose.DOCUMENT_KEY,
        subject=document_id,
    )
    return dek, sealed


def content_box(box: SecretBox, document: Document) -> SecretBox:
    """The box keyed by the document's DEK; a DEK that does not open loses the history."""
    opened = box.unseal(
        document.dek_sealed, purpose=SecretPurpose.DOCUMENT_KEY, subject=document.id
    )
    if opened is None:
        msg = str(document.id)
        raise DocumentUnreadableError(msg)
    return SecretBox(active=base64.b64decode(opened), algorithm=box.algorithm)


def body_sha256(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CommentReader:
    """Who is reading a document's comments, as far as naming authors goes."""

    org_id: uuid.UUID | None
    #: In the owning firm: every comment names its person.
    is_owner_firm: bool
    #: May list the document's grants (the owning firm's editors, as
    #: ``list_grants``): every comment names its firm.
    sees_grantees: bool


@dataclass(frozen=True)
class ShownAuthor:
    org_id: uuid.UUID | None
    org_name: str
    operator_id: uuid.UUID | None


def comment_reader(
    ctx: AuthContext, document: Document, permission: DocumentPermission
) -> CommentReader:
    is_owner_firm = ctx.org_id == document.owner_org_id
    return CommentReader(
        org_id=ctx.org_id,
        is_owner_firm=is_owner_firm,
        sees_grantees=is_owner_firm and permission is DocumentPermission.EDIT,
    )


def reader_labels(
    owner_org_id: uuid.UUID, author_orgs: Sequence[uuid.UUID]
) -> dict[uuid.UUID, str]:
    """A "Reader N" label for each commenting firm but the owner, by first comment.

    The order is the document's own, so a label is stable within it and says
    nothing across documents; every reader gets the same numbering, so two
    grantees comparing notes agree on who "Reader 2" is without learning who.
    """
    firsts = list(dict.fromkeys(org for org in author_orgs if org != owner_org_id))
    return {org: f"Reader {number}" for number, org in enumerate(firsts, start=1)}


def shown_author(
    reader: CommentReader,
    *,
    owner_org_id: uuid.UUID,
    org_id: uuid.UUID,
    org_name: str,
    operator_id: uuid.UUID,
    label: str | None,
) -> ShownAuthor:
    """How one comment names its author to this reader (SF-106).

    Only the owning firm's editors may know who else holds the document, so to
    anyone else a third firm is a label. Every grantee knows whose document it
    is, and who it is itself, so those two firms are named. The person is named
    only within the owning firm, and never beside a label: an operator id is
    stable across documents, so it would link "Reader 1" here to a label there.
    """
    if reader.sees_grantees or org_id in {owner_org_id, reader.org_id} or label is None:
        person = operator_id if reader.is_owner_firm else None
        return ShownAuthor(org_id=org_id, org_name=org_name, operator_id=person)
    return ShownAuthor(org_id=None, org_name=label, operator_id=None)


def comment_view(
    content: SecretBox, document_id: uuid.UUID, row: DocumentComment, shown: ShownAuthor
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


def document_reference(url: str, version: DocumentVersion) -> dict[str, object]:
    return {
        "source_name": DOCUMENT_REFERENCE_SOURCE,
        "description": f"the finished document, version {version.number}",
        "url": url,
        "hashes": {"SHA-256": version.content_sha256},
    }


def report_bundle(document: Document, cited: frozenset[str], now: dt.datetime) -> dict[str, Any]:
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
