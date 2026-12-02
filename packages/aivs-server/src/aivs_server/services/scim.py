"""What the member directory may do to people over SCIM: turn them off (Q46).

Removing someone from the ISAC's member directory used to stop only their
next sign-in: their AIVS account stayed active, and a live session lasted
until its maximum age. Mike's answer to Q46 is a deprovision-only SCIM 2.0
endpoint, so Entra ID or Okta can turn a person off the moment they leave.

Deprovision-only means:

- **Nobody is created.** A first sign-in already creates people
  (identity-federation.md §5); SCIM creating them too would be a second door
  with its own rules.
- **Nothing is elevated, and nothing but ``active`` changes.** Roles are
  AIVS's (SF-65); a name or address the directory sends is ignored.
- **Only people the member issuer linked** are visible or touchable: never
  ISAC staff, never a person who signs in with a certificate and password.
- **Back on only what the directory turned off.** A person AIVS deactivated
  for its own reasons stays off, whatever the directory says.

Turning someone off ends their sessions at once, rather than at their next
request, so the audit log says when access ended.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from sqlalchemy import Select, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from aivs_schemas.enums import OrgStatus
from aivs_server.audit.log import AuditAction, record
from aivs_server.db.models import Operator, Organization, PortalSession

__all__ = [
    "ScimRefusedError",
    "deactivate_person",
    "directory_people",
    "directory_person",
    "reactivate_person",
    "requested_active",
    "token_matches",
]


class ScimRefusedError(ValueError):
    """A request the endpoint will not carry out; the message says why."""


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------
def token_matches(presented: str, digests: Iterable[str | None]) -> bool:
    """Whether the presented bearer token hashes to a configured digest.

    Every configured digest is compared, in constant time, whether or not an
    earlier one matched, so the time taken does not say which one did.
    """
    presented_digest = hashlib.sha256(presented.encode("utf-8")).hexdigest()
    matched = False
    for digest in digests:
        if digest is not None:
            matched |= hmac.compare_digest(presented_digest, digest)
    return matched


# ---------------------------------------------------------------------------
# Reading the request
# ---------------------------------------------------------------------------
def requested_active(operations: Iterable[Mapping[str, Any]]) -> bool | None:
    """The ``active`` value a SCIM PatchOp sets, or ``None`` if it sets none.

    Entra ID sends ``{"op": "Replace", "path": "active", "value": "False"}``;
    Okta sends ``{"op": "replace", "value": {"active": false}}``. Every other
    attribute is ignored: the directory may change nothing else here.
    """
    wanted: bool | None = None
    for operation in operations:
        if str(operation.get("op", "")).lower() not in {"replace", "add"}:
            continue
        path = str(operation.get("path", "")).lower()
        value = operation.get("value")
        if path == "active":
            wanted = _as_bool(value)
        elif not path and isinstance(value, Mapping) and "active" in value:
            wanted = _as_bool(value["active"])
    return wanted


def _as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in {"true", "false"}:
        return value.lower() == "true"
    reason = "active must be true or false"
    raise ScimRefusedError(reason)


# ---------------------------------------------------------------------------
# Who the directory may see
# ---------------------------------------------------------------------------
def _people_of(issuer: str) -> Select[tuple[Operator]]:
    return (
        select(Operator)
        .join(Organization, Organization.id == Operator.org_id)
        .where(
            Operator.federated_issuer == issuer,
            Organization.status != OrgStatus.OFFBOARDED,
        )
    )


async def directory_people(
    session: AsyncSession,
    *,
    issuer: str,
    user_name: str | None,
    offset: int,
    limit: int,
) -> tuple[int, list[Operator]]:
    """The people the member issuer linked, optionally one ``userName``; with the total."""
    query = _people_of(issuer)
    if user_name is not None:
        query = query.where(func.lower(Operator.email) == user_name.lower())
    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    page = await session.scalars(query.order_by(Operator.id).offset(offset).limit(limit))
    return total or 0, list(page.all())


async def directory_person(
    session: AsyncSession, *, issuer: str, person_id: uuid.UUID, for_update: bool
) -> Operator | None:
    """One person the member issuer linked, or ``None``: the same answer for an id
    that does not exist and one the directory may not see."""
    query = _people_of(issuer).where(Operator.id == person_id)
    if for_update:
        query = query.with_for_update(of=Operator).execution_options(populate_existing=True)
    person: Operator | None = await session.scalar(query)
    return person


# ---------------------------------------------------------------------------
# Turning off and on (the caller commits)
# ---------------------------------------------------------------------------
async def deactivate_person(session: AsyncSession, person: Operator, *, now: dt.datetime) -> None:
    """Turn the person off and end their sessions. Idempotent: the directory
    repeats itself, and a second request changes and records nothing."""
    if not person.is_active:
        return
    person.is_active = False
    person.directory_deactivated_at = now
    ended = await session.scalars(
        update(PortalSession)
        .where(PortalSession.operator_id == person.id, PortalSession.revoked_at.is_(None))
        .values(revoked_at=now)
        .returning(PortalSession.id)
    )
    await _audit(
        session,
        AuditAction.OPERATOR_DIRECTORY_DEACTIVATED,
        person,
        {"sessions_ended": len(ended.all())},
    )


async def reactivate_person(session: AsyncSession, person: Operator, *, now: dt.datetime) -> None:
    """Turn back on a person the directory turned off; refuse anyone else."""
    del now
    if person.is_active:
        return
    if person.directory_deactivated_at is None:
        reason = "this person was deactivated in AIVS, not by the directory"
        raise ScimRefusedError(reason)
    person.is_active = True
    person.directory_deactivated_at = None
    await _audit(session, AuditAction.OPERATOR_DIRECTORY_REACTIVATED, person, {})


async def _audit(
    session: AsyncSession, action: str, person: Operator, details: Mapping[str, Any]
) -> None:
    await record(
        session,
        action=action,
        # The directory is not a principal of its own in the audit log: the
        # instance acted, on the directory's word, and actor_id says whose.
        actor_type="system",
        actor_id="scim",
        org_id=person.org_id,
        resource_type="operator",
        resource_id=str(person.id),
        details=dict(details),
    )
