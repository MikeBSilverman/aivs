"""Authentication on the staff login (Phase P slice 3e).

The member login holds nothing on ``operators`` or ``portal_sessions``
(``db.grants.MEMBER_GRANTS``). It held SELECT on every column of
``operators``, ``password_hash`` included, so SQL on the member path could
carry every operator's Argon2id hash away -- the ISAC's staff among them -- and
guess at leisure. It could also insert an operator naming any organisation
(R27) and rewrite a peer's lockout counter or spent TOTP step (R28).

Yet a member's request authenticates through those tables before anyone knows
who is asking. So authentication runs here, and every function holds one
invariant, which nothing else here makes true:

* it opens a staff session of its own, keyed only on what the caller
  presented -- a session token, an email with the organisation of the
  certificate that carried it, an identity the member issuer signed, a
  certificate the caller may manage, the member directory's bearer token for
  the people that issuer linked (SCIM, Q46) -- and on nothing the caller names;
* it commits or rolls back before it returns, and returns values, never the
  session or a row still attached to it.

What each check refuses is ``auth.sessions``' and ``services.sso``'s, unchanged.
``tests/unit/test_staff_session_reach.py`` admits this module by name.
"""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aivs_server.audit.log import AuditAction, record
from aivs_server.auth.oidc import VerifiedIdentity
from aivs_server.auth.passwords import generate_totp_secret, hash_password
from aivs_server.auth.secretbox import SecretBox, SecretPurpose
from aivs_server.auth.sessions import (
    EstablishedSession,
    authenticate_operator,
    establish_session,
    establish_sso_session,
    revoke_session,
    revoke_sessions_for_certificate,
)
from aivs_server.config import Settings
from aivs_server.db.clock import database_now
from aivs_server.db.engine import get_sessionmaker
from aivs_server.db.models import Operator
from aivs_server.services import scim
from aivs_server.services.operators import enrolment_digest
from aivs_server.services.sso import SignIn, resolve_member_sign_in

__all__ = [
    "DirectoryPerson",
    "EnrolmentRejectedError",
    "authentication_session",
    "close_sessions_for_certificate",
    "complete_enrolment",
    "directory_people_page",
    "directory_person_view",
    "set_directory_person_active",
    "sign_in_federated",
    "sign_in_with_password",
    "sign_out",
]


@asynccontextmanager
async def authentication_session() -> AsyncIterator[AsyncSession]:
    """A staff session for resolving who is calling, rolled back unless committed.

    For ``auth.deps`` and the portal's session resolution, which read the
    certificate or token presented and commit their own bookkeeping.
    """
    async with get_sessionmaker()() as session:
        try:
            yield session
        finally:
            await session.rollback()


async def sign_in_with_password(
    settings: Settings,
    *,
    email: str,
    password: str,
    totp_code: str,
    org_id: uuid.UUID,
    cert_fingerprint: str,
    secret_box: SecretBox,
    source_ip: str | None,
    user_agent: str | None,
) -> EstablishedSession:
    """Check a person's credentials from ``org_id``'s certificate and start their session.

    ``SessionRejectedError`` as ``authenticate_operator`` and ``establish_session``
    raise it; each commits its own bookkeeping, a failed attempt's included.
    """
    async with authentication_session() as session:
        operator = await authenticate_operator(
            session,
            email=email,
            password=password,
            totp_code=totp_code,
            org_id=org_id,
            secret_box=secret_box,
            now=dt.datetime.now(dt.UTC),
        )
        return await establish_session(
            session,
            settings,
            operator=operator,
            cert_fingerprint=cert_fingerprint,
            source_ip=source_ip,
            user_agent=user_agent,
            now=dt.datetime.now(dt.UTC),
        )


async def sign_out(token: str) -> None:
    """End the session ``token`` names. Idempotent."""
    async with authentication_session() as session:
        await revoke_session(session, token=token, now=dt.datetime.now(dt.UTC))


async def sign_in_federated(
    settings: Settings,
    identity: VerifiedIdentity,
    *,
    device_cookie: str,
    source_ip: str | None,
    user_agent: str | None,
    now: dt.datetime,
) -> tuple[SignIn, EstablishedSession]:
    """Sign a verified member identity in, provisioning it if allowed, and start its session.

    ``SsoRejectedError`` and ``SessionRejectedError`` as the two steps raise
    them; on either, nothing the sign-in wrote (a provisioned operator) is kept.
    """
    async with authentication_session() as session:
        sign_in = await resolve_member_sign_in(
            session, identity, jit_provisioning=settings.oidc_member_jit_provisioning
        )
        established = await establish_sso_session(
            session,
            settings,
            operator=sign_in.operator,
            issuer=identity.issuer,
            subject=identity.subject,
            device_cookie=device_cookie,
            amr=identity.amr,
            source_ip=source_ip,
            user_agent=user_agent,
            now=now,
        )
        await session.commit()
        return sign_in, established


async def close_sessions_for_certificate(fingerprint: str) -> int:
    """End every session bound to a certificate its caller has just revoked. The count.

    Committed on its own, before the caller's revocation commits: a session
    closed for a revocation that then rolls back costs a person a sign-in,
    and ``resolve_session`` refuses a revoked certificate's sessions anyway.
    """
    async with authentication_session() as session:
        closed = await revoke_sessions_for_certificate(
            session, fingerprint=fingerprint, now=dt.datetime.now(dt.UTC)
        )
        await session.commit()
        return closed


# ---------------------------------------------------------------------------
# The member directory (SCIM, Q46). The caller has shown the directory's
# token (``api.scim``); each function reaches only people the member issuer
# linked, which is ``services.scim``'s rule.
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class DirectoryPerson:
    """What the directory is told about a person: no row leaves the session."""

    id: uuid.UUID
    user_name: str
    active: bool

    @classmethod
    def of(cls, person: Operator) -> DirectoryPerson:
        return cls(id=person.id, user_name=person.email, active=person.is_active)


async def directory_people_page(
    issuer: str, *, user_name: str | None, offset: int, limit: int
) -> tuple[int, list[DirectoryPerson]]:
    async with authentication_session() as session:
        total, people = await scim.directory_people(
            session, issuer=issuer, user_name=user_name, offset=offset, limit=limit
        )
        return total, [DirectoryPerson.of(person) for person in people]


async def directory_person_view(issuer: str, person_id: uuid.UUID) -> DirectoryPerson | None:
    async with authentication_session() as session:
        person = await scim.directory_person(
            session, issuer=issuer, person_id=person_id, for_update=False
        )
        return DirectoryPerson.of(person) if person is not None else None


async def set_directory_person_active(
    issuer: str, person_id: uuid.UUID, *, wanted: bool | None
) -> DirectoryPerson | None:
    """Turn the person off or back on, as the directory asks, under their row lock.

    ``None`` for a person the directory may not see; ``ScimRefusedError``,
    with nothing written, for one it may not turn back on.
    """
    async with authentication_session() as session:
        person = await scim.directory_person(
            session, issuer=issuer, person_id=person_id, for_update=True
        )
        if person is None:
            return None
        if wanted is not None:
            await scim.set_active(session, person, wanted=wanted, now=await database_now(session))
            await session.commit()
        return DirectoryPerson.of(person)


class EnrolmentRejectedError(Exception):
    """The one refusal for an enrolment link: unknown, used, expired, or another firm's."""


@dataclass(frozen=True)
class Enrolment:
    operator_id: uuid.UUID
    email: str
    #: The new second factor's seed, shown to the person once and never again.
    totp_seed: str


async def complete_enrolment(
    *,
    token: str,
    password: str,
    org_id: uuid.UUID,
    secret_box: SecretBox,
) -> Enrolment:
    """Set an invited person's own password and second factor, and spend their link.

    ``org_id`` is the organisation of the certificate the request came on, as
    for a sign-in: a link works only from its own firm's certificate, so a
    link that leaks outside the firm is useless. Every refusal is one
    ``EnrolmentRejectedError``, so the answer says nothing about which links
    exist. ``ValueError`` for a password below the minimum, before anything
    is written.
    """
    password_hash = hash_password(password)
    async with authentication_session() as session:
        now = await database_now(session)
        person = await session.scalar(
            select(Operator)
            .where(Operator.enrolment_token_sha256 == enrolment_digest(token))
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if person is None or not _may_enrol(person, org_id=org_id, now=now):
            raise EnrolmentRejectedError
        seed = generate_totp_secret()
        person.password_hash = password_hash
        person.totp_secret_encrypted = secret_box.seal(
            seed, purpose=SecretPurpose.TOTP, subject=person.id
        )
        person.totp_enrolled_at = now
        person.enrolment_token_sha256 = None
        person.enrolment_expires_at = None
        await record(
            session,
            action=AuditAction.OPERATOR_ENROLLED,
            actor_type="operator",
            actor_id=str(person.id),
            org_id=person.org_id,
            resource_type="operator",
            resource_id=str(person.id),
        )
        await session.commit()
        return Enrolment(operator_id=person.id, email=person.email, totp_seed=seed)


def _may_enrol(person: Operator, *, org_id: uuid.UUID, now: dt.datetime) -> bool:
    """An active person of the certificate's own firm, with a link not yet expired."""
    return (
        person.is_active
        and person.org_id == org_id
        and person.enrolment_expires_at is not None
        and person.enrolment_expires_at > now
    )
