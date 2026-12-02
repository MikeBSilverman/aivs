"""Creating, inviting and deactivating the humans who use the system.

The rules for what an operator *is* -- a sealed second factor bound to its own
id, a hashed password of minimum length, roles the organisation is allowed to
hold -- live here once, whichever door creates the person:

* ``create_operator``: the host's bootstrap command, which sets a password.
* ``invite_operator``: the app, for a member firm's people. The person gets a
  one-time enrolment link and sets their own password and second factor
  (``staff_auth.complete_enrolment``), so whoever invited them never holds
  their credentials. ISAC staff are still created only from the host: a
  signed-in session that could mint editors is a power nobody needs online.
* ``deactivate_operator``: turning a person off, which ends their sessions in
  the same transaction and never leaves the instance without a system admin.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import secrets
import uuid
from collections.abc import Iterable
from typing import Final

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from aivs_schemas.enums import OperatorRole, OrgType
from aivs_server.audit.log import AuditAction, record
from aivs_server.auth.context import AuthContext
from aivs_server.auth.passwords import generate_totp_secret, hash_password
from aivs_server.auth.policy import can_deactivate_staff
from aivs_server.auth.secretbox import SecretBox, SecretPurpose
from aivs_server.db.clock import database_now
from aivs_server.db.models import Operator, Organization, PortalSession
from aivs_server.services.mail_domains import address_in_organisation_domains

__all__ = [
    "ENROLMENT_LIFETIME",
    "INVITABLE_ROLES",
    "ISAC_ONLY_ROLES",
    "OperatorError",
    "create_operator",
    "deactivate_operator",
    "deactivate_staff",
    "enrolment_digest",
    "invite_operator",
]

#: How long an enrolment link works. Long enough to reach a person over a
#: weekend, short enough that a link forwarded or left in a mailbox dies.
ENROLMENT_LIFETIME: Final[dt.timedelta] = dt.timedelta(hours=72)

#: What a member firm's person may be invited as. ``org_admin`` administers the
#: firm; ``auditor`` reads its audit trail for a stated engagement (R21).
INVITABLE_ROLES: Final[frozenset[OperatorRole]] = frozenset(
    {OperatorRole.ANALYST, OperatorRole.ORG_ADMIN, OperatorRole.AUDITOR}
)

#: Roles that mean something only at the hosting ISAC. Granting one to a member
#: firm's operator would be inert -- policy checks the organisation first -- but
#: an inert grant is a claim the system does not keep, and it would read as real
#: to anyone auditing who holds what.
ISAC_ONLY_ROLES: frozenset[OperatorRole] = frozenset(
    {
        OperatorRole.SYSTEM_ADMIN,
        OperatorRole.ISAC_ANALYST,
        OperatorRole.ISAC_EDITOR,
        OperatorRole.ISAC_MEMBERSHIP,
    }
)


class OperatorError(ValueError):
    """An operator could not be created as asked."""


async def create_operator(
    session: AsyncSession,
    ctx: AuthContext | None,
    *,
    organisation: Organization,
    email: str,
    display_name: str,
    password: str,
    roles: Iterable[OperatorRole],
    secret_box: SecretBox,
    role_expires_at: dt.datetime | None,
    now: dt.datetime,
) -> tuple[Operator, str]:
    """Create an operator. Returns it and the TOTP seed, to be shown exactly once.

    The id is generated here, before sealing, because the seed is sealed with
    the operator's own id as additional data and a column default is not applied
    until INSERT -- a seal made against ``None`` would never open (CLAUDE.md
    section 5). Does not commit.
    """
    held = _checked_roles(organisation, roles, role_expires_at, now)
    seed = generate_totp_secret()
    operator_id = uuid.uuid4()
    operator = Operator(
        id=operator_id,
        org_id=organisation.id,
        email=email.strip().lower(),
        display_name=display_name,
        roles=sorted(held),
        password_hash=hash_password(password),
        totp_secret_encrypted=secret_box.seal(
            seed, purpose=SecretPurpose.TOTP, subject=operator_id
        ),
        is_active=True,
        role_expires_at=role_expires_at,
    )
    session.add(operator)
    await _record_created(session, ctx, operator, held)
    return operator, seed


def _checked_roles(
    organisation: Organization,
    roles: Iterable[OperatorRole],
    role_expires_at: dt.datetime | None,
    now: dt.datetime,
) -> frozenset[OperatorRole]:
    """The roles, if this organisation may hold them; ``OperatorError`` otherwise."""
    held = frozenset(roles)
    if not held:
        msg = "an operator needs at least one role"
        raise OperatorError(msg)
    if OperatorRole.ORG_ADMIN in held and organisation.org_type is OrgType.ADMIN:
        # A member firm's role; at the ISAC it grants nothing (policy.is_org_admin),
        # and an inert grant reads as real to anyone auditing who holds what.
        msg = "org_admin is a member firm's role; the hosting ISAC uses its own roles"
        raise OperatorError(msg)
    _require_auditor_terms(held, role_expires_at, now)
    misplaced = held & ISAC_ONLY_ROLES
    if misplaced and organisation.org_type is not OrgType.ADMIN:
        msg = (
            f"{', '.join(sorted(role.value for role in misplaced))} can only be held at "
            "the hosting ISAC"
        )
        raise OperatorError(msg)
    return held


async def _record_created(
    session: AsyncSession,
    ctx: AuthContext | None,
    operator: Operator,
    held: frozenset[OperatorRole],
    **extra: str,
) -> None:
    role_expires_at = operator.role_expires_at
    await record(
        session,
        action=AuditAction.OPERATOR_CREATED,
        ctx=ctx,
        org_id=operator.org_id,
        resource_type="operator",
        resource_id=str(operator.id),
        # Roles, not the email: the audit log is immutable, and a person's
        # address in it could never be removed when they leave.
        details={
            "roles": sorted(role.value for role in held),
            # An auditor's end date: when the engagement recorded here stops.
            **({"role_expires_at": role_expires_at.isoformat()} if role_expires_at else {}),
            **extra,
        },
    )


def _require_auditor_terms(
    held: frozenset[OperatorRole], role_expires_at: dt.datetime | None, now: dt.datetime
) -> None:
    """An auditor holds that role alone, until a stated time; nobody else has an end date.

    Alone, because an auditor who can also edit or administer is reviewing its
    own actions. Expiring, because an engagement ends and a reader of the whole
    audit trail who outlives it is the access nobody remembers to remove. The
    database refuses both too (``ck_operators_auditor_alone_and_expiring``);
    this says why in words.
    """
    is_auditor = OperatorRole.AUDITOR in held
    if is_auditor and held != {OperatorRole.AUDITOR}:
        msg = "an auditor holds no other role"
        raise OperatorError(msg)
    if is_auditor and (role_expires_at is None or role_expires_at <= now):
        msg = "an auditor needs an end date in the future"
        raise OperatorError(msg)
    if not is_auditor and role_expires_at is not None:
        msg = "only an auditor's access has an end date"
        raise OperatorError(msg)


def enrolment_digest(token: str) -> str:
    """The SHA-256 an enrolment link is kept as: the link itself is never stored."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


async def invite_operator(
    session: AsyncSession,
    ctx: AuthContext,
    *,
    organisation: Organization,
    email: str,
    display_name: str,
    roles: Iterable[OperatorRole],
    role_expires_at: dt.datetime | None,
    now: dt.datetime,
) -> tuple[Operator, str]:
    """Invite a person to a member firm. Returns them and the enrolment link's token, once.

    The person has no password and no second factor until they enrol; the
    token is kept only as its digest. Only a member firm's people are invited
    in the app, and only as ``INVITABLE_ROLES``: the hosting ISAC's staff are
    created from the host. Who may invite is the caller's to check
    (``policy.can_manage_people``). Does not commit.
    """
    if organisation.org_type is OrgType.ADMIN:
        msg = "the hosting ISAC's staff are created from the host, not invited"
        raise OperatorError(msg)
    held = _checked_roles(organisation, roles, role_expires_at, now)
    beyond = held - INVITABLE_ROLES
    if beyond:
        msg = f"{', '.join(sorted(role.value for role in beyond))} cannot be invited"
        raise OperatorError(msg)
    # Addresses are unique across the instance, so an invitation refused as a
    # duplicate would say that some other firm's address is registered here.
    # Held to the firm's own recorded domains (SF-104), the only addresses an
    # inviter can probe are its own firm's.
    if not await address_in_organisation_domains(session, address=email, org_id=organisation.id):
        msg = "the address must be in one of the firm's recorded mail domains"
        raise OperatorError(msg)
    token = secrets.token_urlsafe(32)
    operator = Operator(
        id=uuid.uuid4(),
        org_id=organisation.id,
        email=email.strip().lower(),
        display_name=display_name,
        roles=sorted(held),
        password_hash=None,
        totp_secret_encrypted=None,
        is_active=True,
        role_expires_at=role_expires_at,
        enrolment_token_sha256=enrolment_digest(token),
        enrolment_expires_at=now + ENROLMENT_LIFETIME,
    )
    session.add(operator)
    await _record_created(session, ctx, operator, held, via="invitation")
    return operator, token


async def deactivate_operator(
    session: AsyncSession, ctx: AuthContext, operator: Operator, *, now: dt.datetime
) -> int:
    """Turn ``operator`` off and end every session they hold. Returns how many ended.

    ``operator`` is loaded under its row lock by the caller, who has checked
    who may do this (``policy.can_manage_people``, ``can_deactivate_staff``).
    A pending enrolment link dies with them. The last active system admin is
    refused: an instance nobody can administer is recovered only from the
    host. Idempotent, recording nothing the second time. Does not commit.
    """
    if not operator.is_active:
        return 0
    if OperatorRole.SYSTEM_ADMIN in operator.roles and await _active_system_admins(session) <= 1:
        msg = "this is the last active system admin; create another from the host first"
        raise OperatorError(msg)
    operator.is_active = False
    operator.enrolment_token_sha256 = None
    operator.enrolment_expires_at = None
    ended = await _end_sessions(session, operator.id, now=now)
    await record(
        session,
        action=AuditAction.OPERATOR_DEACTIVATED,
        ctx=ctx,
        org_id=operator.org_id,
        resource_type="operator",
        resource_id=str(operator.id),
        details={"sessions_ended": ended},
    )
    return ended


async def deactivate_staff(session: AsyncSession, ctx: AuthContext, operator_id: uuid.UUID) -> bool:
    """Turn off one of the hosting ISAC's own people. ``False`` if absent or not allowed.

    A system admin only (``policy.can_deactivate_staff``), and only a person in
    the ISAC's own organisation, looked up there, so a member's person is the
    same "absent" an unknown id is. On the caller's own session, which is the
    staff login. Does not commit.
    """
    if not can_deactivate_staff(ctx):
        return False
    person = await session.scalar(
        select(Operator)
        .where(Operator.id == operator_id, Operator.org_id == ctx.org_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if person is None:
        return False
    await deactivate_operator(session, ctx, person, now=await database_now(session))
    return True


async def _active_system_admins(session: AsyncSession) -> int:
    """How many system admins are active, with their rows locked.

    Locked so that two deactivations of the last two cannot each count the
    other and both pass.
    """
    held = await session.scalars(
        select(Operator.id)
        .where(Operator.is_active.is_(True), Operator.roles.contains([OperatorRole.SYSTEM_ADMIN]))
        .order_by(Operator.id)
        .with_for_update()
    )
    return len(held.all())


async def _end_sessions(session: AsyncSession, operator_id: uuid.UUID, *, now: dt.datetime) -> int:
    ended = await session.scalars(
        update(PortalSession)
        .where(PortalSession.operator_id == operator_id, PortalSession.revoked_at.is_(None))
        .values(revoked_at=now)
        .returning(PortalSession.id)
    )
    return len(ended.all())
