"""ORM model definitions -- the authoritative shape of an AIVS instance.

Two conventions are applied deliberately throughout and are worth stating once
rather than repeating at every table:

**Nothing of evidentiary value is deletable.** Foreign keys use ``RESTRICT``
rather than ``CASCADE`` except for rows that are pure ephemera (sessions,
webhook delivery attempts) or pure configuration (webhook registrations). The
receipts, transitions, and audit trail are the product's regulatory value; a
stray cascade that quietly erased them would be a defect, not a convenience.

**The audit log has no foreign keys at all.** It records *what an actor did at a
point in time*, which must remain readable even if the referenced org, operator,
or submission is later altered. Constraining it would couple the record of
history to the current state of the world, which is precisely what an audit log
must not do.
"""

from __future__ import annotations

import datetime as dt
import uuid
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Final

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB, ExcludeConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from aivs_schemas.enums import (
    RULE_ELIGIBLE_ORG_TYPES,
    TLP,
    AckType,
    AckVia,
    CertStatus,
    CircleRole,
    DiscoveryScope,
    DocumentPermission,
    DocumentState,
    EmbargoPolicy,
    EmbargoStatus,
    GrantPrincipal,
    MailDomainChangeKind,
    MailDomainChangeStatus,
    NotificationCadence,
    OperatorRole,
    OrgStatus,
    OrgType,
    PostureStatus,
    ProposalOutcome,
    ReadingDepth,
    SsvcPriority,
    SubmissionKind,
    SubmissionLane,
    SubmissionSource,
    SubmissionState,
    TriageDisposition,
    VexJustification,
)
from aivs_server.db.base import Base, TimestampMixin, pg_enum

if TYPE_CHECKING:  # pragma: no cover
    pass

__all__ = [
    "ATTRIBUTION_SCHEMA",
    "Acknowledgment",
    "AuditLog",
    "Circle",
    "CircleMembership",
    "ClientCertificate",
    "DetectionState",
    "Distribution",
    "Document",
    "DocumentComment",
    "DocumentGrant",
    "DocumentRead",
    "DocumentVersion",
    "EmailDelivery",
    "Embargo",
    "InboundEmail",
    "InstanceControl",
    "MailDomainChange",
    "ModelRead",
    "Operator",
    "OrgPosture",
    "OrgSharingCode",
    "Organization",
    "PendingNotice",
    "PortalSession",
    "SectorEvent",
    "StixObject",
    "Submission",
    "SubmissionFiler",
    "SubmissionTransition",
    "SubmissionTriage",
    "TaxiiCollection",
    "TaxiiStatus",
    "Webhook",
    "WebhookDelivery",
]

# A SHA-256 fingerprint rendered as lowercase hex. Enforced in the database so
# that a bug in the parsing layer cannot store a mixed-case or truncated value
# that would then silently fail to match on lookup.
_SHA256_HEX = "^[0-9a-f]{64}$"


#: The current transaction's id as a bigint, for ``xact_id`` columns.
_CURRENT_XACT_ID = "(pg_current_xact_id())::text::bigint"

#: For a table the member login may write and not read (``db.grants``).
#: SQLAlchemy otherwise appends ``RETURNING id`` to every insert, which
#: Postgres refuses without SELECT on the column; without it, the key is taken
#: from the sequence first, which the member login may use.
_WRITE_WITHOUT_READING: Final = {"implicit_returning": False}


class Organization(TimestampMixin, Base):
    """A member firm, or the hosting ISAC itself (``org_type == ADMIN``)."""

    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    org_type: Mapped[OrgType] = mapped_column(pg_enum(OrgType, "org_type"), nullable=False)
    status: Mapped[OrgStatus] = mapped_column(
        pg_enum(OrgStatus, "org_status"), nullable=False, default=OrgStatus.PENDING
    )
    #: When a quarantine began; ``None`` when not quarantined. Needed at
    #: reconnection to close the membership interval at the right moment if the
    #: backlog is not to be delivered.
    quarantined_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    #: A legal hold: while set, offboarding keeps what it would otherwise delete
    #: (the organisation's postures), and lifting it on an offboarded
    #: organisation deletes them then. Set and lifted by ISAC membership staff.
    legal_hold_since: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    legal_hold_reason: Mapped[str | None] = mapped_column(Text)
    #: The org's STIX ``identity`` SDO id, used as ``created_by_ref`` on objects
    #: it submits (except where the submission is distributed anonymously).
    stix_identity_id: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    #: The ISAC directory group whose members belong to this organisation, as the
    #: member IdP names it in the group claim. Set at enrolment by membership
    #: staff; a sign-in naming a group that maps to no organisation grants nothing.
    directory_object_id: Mapped[str | None] = mapped_column(String(200), nullable=True, unique=True)
    #: The Salesforce Account whose mail-domain field the hourly sync reads
    #: (Q44), in its 18-character form, as staff typed it. Set by membership
    #: staff; the sync never creates an organisation and reads no Account not
    #: named here. Unique without case (``uq_organizations_salesforce_account``):
    #: the 18-character id is case-insensitive, and the sync compares it so.
    salesforce_account_id: Mapped[str | None] = mapped_column(String(18), nullable=True)
    contact_email: Mapped[str | None] = mapped_column(String(320), nullable=True)
    #: How often the organisation is told content became visible to it. The
    #: default is today's behaviour: one notice per submission, at once.
    notification_cadence: Mapped[NotificationCadence] = mapped_column(
        pg_enum(NotificationCadence, "notification_cadence"),
        nullable=False,
        default=NotificationCadence.IMMEDIATE,
        server_default=NotificationCadence.IMMEDIATE.value,
    )
    #: The mailbox the organisation's digest is emailed to, if it wants one.
    #: A routing address the member chose (a SOC queue), not a person's, and
    #: only ever sent the contentless digest (``notify.digest``).
    digest_email: Mapped[str | None] = mapped_column(String(320), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "(legal_hold_since IS NULL) = (legal_hold_reason IS NULL)",
            name="legal_hold_has_reason",
        ),
        CheckConstraint("slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'", name="slug_format"),
        CheckConstraint(
            "stix_identity_id ~ '^identity--[0-9a-f-]{36}$'", name="stix_identity_format"
        ),
        CheckConstraint(
            "salesforce_account_id ~ '^[A-Za-z0-9]{18}$'", name="salesforce_account_format"
        ),
        Index(
            "uq_organizations_salesforce_account",
            func.upper(text("salesforce_account_id")),
            unique=True,
        ),
        # One hosting ISAC per instance. Policy keys ISAC powers on the type,
        # not on an id, so a second admin-type organisation would be a second
        # ISAC whose operators hold every ISAC role they are given.
        Index(
            "uq_organizations_one_admin",
            "org_type",
            unique=True,
            postgresql_where=text("org_type = 'admin'"),
        ),
        # One automation organisation, for the same reason: ownership counts
        # its versions as the ISAC's by type (services/ownership.py), so a
        # second one would be a second identity able to version the ISAC's
        # canonical records.
        Index(
            "uq_organizations_one_automation",
            "org_type",
            unique=True,
            postgresql_where=text("org_type = 'automation'"),
        ),
    )

    certificates: Mapped[list[ClientCertificate]] = relationship(back_populates="organization")
    operators: Mapped[list[Operator]] = relationship(back_populates="organization")


#: ``services.mail_domains.parse_mail_domain``'s output, restated where a
#: hand-written row would bypass it: lower case, ASCII (an IDN is stored as its
#: A-label), two labels at least, no address and no wildcard.
MAIL_DOMAIN_FORMAT = (
    "domain ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'"
)


class OrgMailDomain(Base):
    """A mail domain the ISAC has recorded as one member's (Q41, R30).

    An address names a person to the email intake and, on a first SSO sign-in,
    to the identity link; without this, whoever could register an address to an
    organisation decided where that address's mail was filed and could squat
    another firm's person. Now an address counts for an organisation only in
    one of its domains. The domain is the key, so one domain is one
    organisation's: a domain two members both claim is a question for the ISAC,
    never a choice the server makes. Exact match, no subdomains, so each one
    the ISAC accepts is one it wrote down.
    """

    __tablename__ = "org_mail_domains"

    domain: Mapped[str] = mapped_column(String(253), primary_key=True)
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    added_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    added_by_operator_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=False
    )

    __table_args__ = (CheckConstraint(MAIL_DOMAIN_FORMAT, name="domain_format"),)


class MailDomainChange(Base):
    """A change to a member's mail domains that the Salesforce sync proposes (Q44).

    Mike's answer to Q44: an edit in Salesforce decides nothing by itself.
    The sync writes what it would change here, and membership staff approve
    or reject each row; approving runs the same writer a hand-typed domain
    does (``services.mail_domains``), so every rule of SF-104 still applies.

    A row is *open* while ``closed_at`` is null, and one change is open at
    most once (the partial unique index). A pending row, a conflict, and a
    rejection the source still asks for are open; the rejection staying open
    is what stops the sync proposing the same change again every hour. Once
    the source stops asking, the sync closes it.
    """

    __tablename__ = "mail_domain_changes"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    domain: Mapped[str] = mapped_column(String(253), nullable=False)
    kind: Mapped[MailDomainChangeKind] = mapped_column(
        pg_enum(MailDomainChangeKind, "mail_domain_change_kind"), nullable=False
    )
    status: Mapped[MailDomainChangeStatus] = mapped_column(
        pg_enum(MailDomainChangeStatus, "mail_domain_change_status"), nullable=False
    )
    proposed_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    decided_by_operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=True
    )
    closed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        CheckConstraint(MAIL_DOMAIN_FORMAT, name="domain_format"),
        # A person decided exactly the approved and rejected rows, and the
        # row names them.
        CheckConstraint(
            "(status IN ('approved', 'rejected')) = (decided_at IS NOT NULL)",
            name="decided_iff_staff_decided",
        ),
        CheckConstraint(
            "(decided_at IS NULL) = (decided_by_operator_id IS NULL)",
            name="decided_names_who",
        ),
        # Pending and conflict rows are open; approved and withdrawn rows are
        # closed; a rejection is open until the source stops asking.
        CheckConstraint(
            "(status IN ('pending', 'conflict') AND closed_at IS NULL)"
            " OR (status IN ('approved', 'withdrawn') AND closed_at IS NOT NULL)"
            " OR status = 'rejected'",
            name="open_matches_status",
        ),
        CheckConstraint("status <> 'conflict' OR kind = 'add'", name="only_additions_conflict"),
        Index(
            "uq_mail_domain_changes_one_open",
            "org_id",
            "domain",
            "kind",
            unique=True,
            postgresql_where=text("closed_at IS NULL"),
        ),
    )


class Operator(TimestampMixin, Base):
    """A human user at a member organisation.

    Authentication is password + TOTP, but the session is additionally bound to
    the organisation identified by the transport-layer client certificate -- see
    ``auth.sessions``. Neither factor alone grants access.
    """

    __tablename__ = "operators"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    #: Every role this operator holds. A set, because a small ISAC's staff wear
    #: several hats and a large one's do not; which is a policy the ISAC sets by
    #: assigning roles, not one the schema should make for it.
    roles: Mapped[list[OperatorRole]] = mapped_column(
        ARRAY(pg_enum(OperatorRole, "operator_role")),
        nullable=False,
        default=lambda: [OperatorRole.ANALYST],
    )
    #: Argon2id hash. Never a raw password, never a reversible encryption.
    #: ``None`` for an operator who signs in only through the ISAC's identity
    #: provider. Local sign-in with no hash always fails (passwords.verify_password).
    password_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: TOTP shared secret, sealed by ``auth.secretbox``: an AEAD under the
    #: key-encryption key (read from a file outside dev), with the operator's id as additional
    #: authenticated data so a seed cannot be moved between rows. The column
    #: name was inaccurate for as long as this was base64; it is accurate now.
    totp_secret_encrypted: Mapped[bytes | None] = mapped_column(nullable=True)
    totp_enrolled_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    #: Throttling state for online password guessing.
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: The TOTP time step of the last code accepted at login. A code for this
    #: step or an earlier one is refused, so each code signs in once (RFC 6238
    #: section 5.2). Written in the login's own row-locked transaction, so two
    #: concurrent logins with one code cannot both pass.
    last_totp_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    #: The federated identity this operator signs in as: issuer and subject,
    #: never email, because addresses are reassigned and subjects are not
    #: (identity-federation.md §4). Both or neither.
    federated_issuer: Mapped[str | None] = mapped_column(String(500), nullable=True)
    federated_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: When the member directory turned this person off over SCIM (Q46). Only
    #: the directory may turn back on what the directory turned off; a person
    #: AIVS deactivated for its own reasons stays off whatever the directory
    #: says. Null while active, and for every other kind of deactivation.
    directory_deactivated_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: The depth this person's vulnerability pages open at when the link names
    #: none. The one stored reading preference: it picks a rendering of what
    #: the operator may already see and confers nothing, which the
    #: authorization matrix proves by running with it set.
    default_depth: Mapped[ReadingDepth | None] = mapped_column(
        pg_enum(ReadingDepth, "reading_depth"), nullable=True
    )
    #: When this operator's access ends. Required for an auditor, who is
    #: engaged for a review rather than employed to operate; checked at every
    #: session resolution and by ``policy.can_read_audit`` against the
    #: caller's ``now``.
    role_expires_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: An invited person's one-time enrolment link, kept only as its SHA-256,
    #: and when it stops working. The person sets their own password and second
    #: factor through it (``staff_auth.complete_enrolment``), so whoever invited
    #: them never holds their credentials. Both null once enrolled, and for
    #: everyone created any other way.
    enrolment_token_sha256: Mapped[str | None] = mapped_column(
        String(64), nullable=True, unique=True
    )
    enrolment_expires_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    organization: Mapped[Organization] = relationship(back_populates="operators")

    __table_args__ = (
        UniqueConstraint(
            "federated_issuer", "federated_subject", name="uq_operators_federated_identity"
        ),
        CheckConstraint(
            "(federated_issuer IS NULL) = (federated_subject IS NULL)",
            name="federated_identity_complete",
        ),
        # An auditor holds that role alone, and never without an end date.
        CheckConstraint(
            "NOT ('auditor' = ANY (roles)) "
            "OR (cardinality(roles) = 1 AND role_expires_at IS NOT NULL)",
            name="auditor_alone_and_expiring",
        ),
        # Only a federated person can have been turned off by the directory,
        # and a person it turned off is off.
        CheckConstraint(
            "directory_deactivated_at IS NULL OR (NOT is_active AND federated_issuer IS NOT NULL)",
            name="directory_deactivation_is_off",
        ),
        # A pending enrolment has its link and its expiry, and no password yet:
        # an invited person has no credential until they set one.
        CheckConstraint(
            "(enrolment_token_sha256 IS NULL) = (enrolment_expires_at IS NULL) "
            "AND (enrolment_token_sha256 IS NULL OR password_hash IS NULL)",
            name="enrolment_pending_has_no_password",
        ),
    )


class ClientCertificate(TimestampMixin, Base):
    """An X.509 client certificate authorising machine access for one org.

    The SHA-256 fingerprint is the identity key, not the subject DN: DNs are
    reissued and reused, fingerprints are not. Revocation is a status flip here,
    checked on every request, which is why the MVP needs no CRL or OCSP
    responder -- the authoritative answer is one indexed lookup away.
    """

    __tablename__ = "client_certificates"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    subject_dn: Mapped[str] = mapped_column(Text, nullable=False)
    issuer_dn: Mapped[str] = mapped_column(Text, nullable=False)
    serial_hex: Mapped[str] = mapped_column(String(80), nullable=False)
    not_before: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    not_after: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[CertStatus] = mapped_column(
        pg_enum(CertStatus, "cert_status"), nullable=False, default=CertStatus.ACTIVE
    )
    revoked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    label: Mapped[str | None] = mapped_column(String(120), nullable=True)
    last_seen_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(f"fingerprint_sha256 ~ '{_SHA256_HEX}'", name="fingerprint_format"),
        CheckConstraint("not_after > not_before", name="validity_ordered"),
        CheckConstraint(
            "(status = 'active' AND revoked_at IS NULL) "
            "OR (status = 'revoked' AND revoked_at IS NOT NULL)",
            name="revocation_consistent",
        ),
        # No separate index on fingerprint_sha256: the unique constraint above
        # already provides one, and the authentication lookup uses it.
    )

    organization: Mapped[Organization] = relationship(back_populates="certificates")


#: RULE_ELIGIBLE_ORG_TYPES as a SQL array literal, sorted so the constraint text is stable.
_RULE_ELIGIBLE_SQL = ", ".join(
    f"'{org_type.value}'" for org_type in sorted(RULE_ELIGIBLE_ORG_TYPES)
)


class Circle(TimestampMixin, Base):
    """A sharing circle -- the unit of trust tiering (e.g. Section 9, GSIB)."""

    __tablename__ = "circles"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: A submission may not be distributed into this circle under a marking
    #: looser than its floor. Lets an operator declare "Section 9 content is
    #: AMBER+STRICT or tighter" once, structurally, instead of per submission.
    minimum_tlp: Mapped[TLP] = mapped_column(pg_enum(TLP, "tlp"), nullable=False, default=TLP.AMBER)
    #: A sandbox: for a member's day-one TIP verification and later exercises.
    #: Its content is real to the TAXII path -- that is what is being tested --
    #: and left out of every figure the ISAC reports: telemetry's reach and
    #: counts, and lead time. Set at creation, never changed after, so a
    #: circle's figures do not change meaning halfway through its life.
    is_sandbox: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    #: Whether short contributions on public content in this circle publish on
    #: submit, for an editor to revoke afterwards. Off unless an editor turns
    #: it on (``services.contributions``).
    post_moderated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    #: Organisation types whose active members belong here automatically, e.g.
    #: ``["section9"]``. Empty means membership is entirely manual.
    #:
    #: The rule is *materialised* into ordinary ``circle_memberships`` rows
    #: rather than evaluated at read time. That costs a reconciliation step, and
    #: buys the thing an ISAC actually needs: "who could see this on 3 March?"
    #: stays a query against stored rows with a join date, rather than a
    #: reconstruction of what every organisation's attributes used to be.
    auto_member_org_types: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, default=list, server_default=text("'{}'::text[]")
    )

    __table_args__ = (
        CheckConstraint("slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'", name="slug_format"),
        # The last of three enforcements of RULE_ELIGIBLE_ORG_TYPES, for writes
        # that do not come through the request model -- a migration, a repair.
        CheckConstraint(
            f"auto_member_org_types <@ ARRAY[{_RULE_ELIGIBLE_SQL}]::text[]",
            name="rule_admits_eligible_types",
        ),
    )

    memberships: Mapped[list[CircleMembership]] = relationship(back_populates="circle")


class CircleMembership(TimestampMixin, Base):
    """Which organisations belong to which circle, and with what rights."""

    __tablename__ = "circle_memberships"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    circle_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("circles.id", ondelete="CASCADE"), nullable=False
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    role: Mapped[CircleRole] = mapped_column(
        pg_enum(CircleRole, "circle_role"), nullable=False, default=CircleRole.MEMBER
    )
    #: When this organisation's access to the circle begins. Content that
    #: *became readable* before it -- whose ``date_added`` is earlier -- is not
    #: readable by them; see ``visible_content_clause``.
    #:
    #: That is the release, not the distribution: an embargoed row's
    #: ``date_added`` is its release instant. Deliberately. Content is
    #: addressed to the circle as it stands when it goes live, the moment it
    #: becomes anyone's to read. Testing at distribution instead would deny it
    #: to a vendor added to a coordination circle during the embargo -- the
    #: party the embargo was waiting for -- and, once it rejoined, hand a firm
    #: removed during the embargo content that first became readable while it
    #: was out. An organisation outside at distribution and back before release
    #: reads it, like any other member who joined during the embargo.
    #:
    #: Deliberately a column of its own rather than a reading of ``created_at``.
    #: This one is load-bearing for authorization, and it is settable: an
    #: organisation re-added after an administrative mistake, or migrated during
    #: a certificate rotation, must be able to keep the history it legitimately
    #: had. ``created_at`` records when the row was written and must go on
    #: meaning only that.
    #:
    #: Every writer sets it, from the database's clock (``db.clock``); the
    #: server default is the transaction's start, which is a different instant
    #: from the one ``left_at`` and ``date_added`` are read at.
    joined_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    #: True when this row was created by the circle's ``auto_member_org_types``
    #: rule rather than by an operator naming this organisation.
    #:
    #: Reconciliation only ever adds or removes rows it owns. An organisation an
    #: operator added by hand is never withdrawn because a rule stopped matching
    #: it, and one an operator deliberately removed is not silently reinstated on
    #: the next reconcile -- which is the behaviour that would make an operator
    #: stop trusting the feature.
    managed_by_rule: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    #: When this interval of membership ended; ``None`` while it is open.
    #:
    #: A membership is an interval, not a row that exists or does not. Leaving
    #: closes it; rejoining opens a new one, so the gap between is never
    #: readable and the earlier interval's content is not lost. Suspension and
    #: quarantine do not touch it at all -- they are organisation *status*,
    #: refused on every request -- which is what keeps a lapsed renewal from
    #: silently costing a member years of a circle's back catalogue.
    left_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    #: Who closed the interval: ``operator`` or ``rule``. A rule never reopens a
    #: membership an operator closed; without this the next reconcile quietly
    #: reinstated a firm an operator had removed by hand.
    ended_by: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (
        # One open interval per organisation per circle ...
        Index(
            "uq_circle_memberships_open_interval",
            "circle_id",
            "org_id",
            unique=True,
            postgresql_where=text("left_at IS NULL"),
        ),
        # ... and no two intervals that overlap. Without this a joined_at
        # repair could backdate an interval over an earlier one. It does not
        # stop a start moving back into the gap *after* an earlier interval
        # (adjacent ranges do not overlap); add_circle_members refuses that.
        ExcludeConstraint(
            ("circle_id", "="),
            ("org_id", "="),
            (func.tstzrange(text("joined_at"), text("left_at"), "[)"), "&&"),
            name="ex_circle_memberships_no_overlap",
            using="gist",
        ),
        CheckConstraint("left_at IS NULL OR left_at > joined_at", name="interval_ordered"),
        CheckConstraint("(left_at IS NULL) = (ended_by IS NULL)", name="ended_by_with_left_at"),
        CheckConstraint(
            "ended_by IS NULL OR ended_by IN ('operator', 'rule', 'offboarding')",
            name="ended_by_known",
        ),
        Index("ix_circle_memberships_org_id_circle_id", "org_id", "circle_id"),
    )

    circle: Mapped[Circle] = relationship(back_populates="memberships")


class TaxiiCollection(TimestampMixin, Base):
    """A TAXII 2.1 collection, which is the public projection of one circle.

    The ``id`` is the UUID members put in their TAXII client configuration, so
    it is stable for the life of the deployment.
    """

    __tablename__ = "taxii_collections"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    circle_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("circles.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    alias: Mapped[str | None] = mapped_column(String(120), nullable=True, unique=True)
    can_read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    can_write: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    __table_args__ = (
        # A collection is the public projection of exactly one circle, and the
        # visibility query returns a circle's entire content through it. Two
        # active collections over the same circle would therefore serve the same
        # objects twice under different ids and split retrieval receipts
        # confusingly across them. Enforce one active collection per circle in
        # the schema rather than trusting operators to. Partial, so retiring a
        # collection and creating its replacement is not blocked.
        Index(
            "uq_taxii_collections_one_active_per_circle",
            "circle_id",
            unique=True,
            postgresql_where=text("is_active"),
        ),
    )

    circle: Mapped[Circle] = relationship()


class Submission(TimestampMixin, Base):
    """A unit of shared intelligence moving through the disclosure workflow."""

    __tablename__ = "submissions"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    # Who filed it, and for whom, is not here: it is held apart in
    # ``attribution.submitters`` (``SubmissionFiler``), read only through
    # ``services.attribution`` (Phase P).
    #: An HMAC of the filer and this submission's id under the attribution key
    #: (``auth.attribution_key``): how the member path asks "is this mine?"
    #: without reading ``attribution``. Per submission, so tags cannot be
    #: matched to gather one firm's filings; keyed outside the database, so SQL
    #: can neither compute nor reverse one. Set by ``attribution.record_filing``.
    owner_tag: Mapped[str] = mapped_column(String(36), nullable=False)
    state: Mapped[SubmissionState] = mapped_column(
        pg_enum(SubmissionState, "submission_state"),
        nullable=False,
        default=SubmissionState.DRAFT,
        index=True,
    )
    tlp: Mapped[TLP] = mapped_column(pg_enum(TLP, "tlp"), nullable=False, default=TLP.AMBER)
    discovery_scope: Mapped[DiscoveryScope] = mapped_column(
        pg_enum(DiscoveryScope, "discovery_scope"), nullable=False
    )
    #: The ISAC reviewer working this submission, if anyone has taken it.
    assignee_operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), nullable=True
    )
    #: An editor's priority. ``None`` means the default derived from the SSVC
    #: decision points (services.priority), computed when shown so it follows
    #: the content rather than freezing at filing.
    priority: Mapped[SsvcPriority | None] = mapped_column(
        pg_enum(SsvcPriority, "ssvc_priority"), nullable=True
    )
    #: Derived from the filing principal when the submission is created, never
    #: from anything the submission says: an automation organisation's filing
    #: is ``system`` however it describes itself. Read by the AI gate at
    #: validate (``services.provenance``).
    source: Mapped[SubmissionSource] = mapped_column(
        pg_enum(SubmissionSource, "submission_source"),
        nullable=False,
        default=SubmissionSource.MEMBER,
        server_default=SubmissionSource.MEMBER.value,
    )
    #: How it reached members: reviewed, a one-click fast-lane contribution, or
    #: post-moderated. The non-review lanes share one hourly limit per
    #: organisation, counted from this column (``services.contributions``).
    lane: Mapped[SubmissionLane] = mapped_column(
        pg_enum(SubmissionLane, "submission_lane"),
        nullable=False,
        default=SubmissionLane.REVIEW,
        server_default=SubmissionLane.REVIEW.value,
    )
    #: A filing an ISAC editor made for the member it is attributed to (SF-68).
    #: Which editor filed it, and on what consent, are held apart with the
    #: submitter (``SubmissionFiler``).
    filed_on_behalf: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    #: When silence confirms a proxy filing: set only when the member was sent
    #: the notice, to a webhook subscribed to it. ``None`` on a proxy filing
    #: means silence never confirms it, and a person at the member must (Mike,
    #: Q1 of 2026-10-14). The member may confirm or withdraw it either way;
    #: until then it is not distributed.
    proxy_confirm_by: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    proxy_confirmed_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: When true the distribution pipeline rewrites ``created_by_ref`` on
    #: outbound objects to the hosting ISAC's identity and withholds the
    #: submitter from every consumer-facing view. Receipts still resolve
    #: internally, so the ISAC can answer questions the members cannot.
    distribute_anonymously: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    superseded_by_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=True
    )
    distributed_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: Bumped by every amendment, and compared on the next: a save made over a
    #: newer one is a 409, not a silent overwrite of a colleague's edit.
    version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    #: A proposal stores no objects and never leaves draft (``SubmissionKind``);
    #: what it proposes is its ``SubmissionProposal``.
    kind: Mapped[SubmissionKind] = mapped_column(
        pg_enum(SubmissionKind, "submission_kind"),
        nullable=False,
        default=SubmissionKind.CONTENT,
        server_default=SubmissionKind.CONTENT.value,
    )

    __table_args__ = (
        CheckConstraint(
            "superseded_by_id IS NULL OR superseded_by_id <> id", name="no_self_supersede"
        ),
        CheckConstraint(
            "(state <> 'distributed') OR (distributed_at IS NOT NULL)",
            name="distributed_has_timestamp",
        ),
        # A proposal is a draft or withdrawn, and nothing else: no writer, a
        # hand-written repair included, can move one toward members.
        CheckConstraint(
            "kind <> 'proposal' OR state IN ('draft', 'withdrawn')",
            name="proposal_never_leaves_draft",
        ),
        # The target of ``submission_proposals``' composite key, so a proposal
        # row can only belong to a submission of kind ``proposal``.
        UniqueConstraint("id", "kind"),
    )

    embargo: Mapped[Embargo | None] = relationship(back_populates="submission", uselist=False)
    stix_objects: Mapped[list[StixObject]] = relationship(back_populates="submission")


class SubmissionProposal(Base):
    """What a proposal submission proposes, for which object (Phase I, slice I4; SF-103).

    One row per proposal submission: the primary key is the submission, and
    the composite key to ``(submissions.id, submissions.kind)`` admits only a
    submission of kind ``proposal``. The values live here rather than as a
    ``stix_objects`` row, so nothing that reads objects -- the feed, the
    canonical record, ownership, versions -- can meet one: never distributed
    is a property of where it is stored, not of a filter.
    """

    __tablename__ = "submission_proposals"

    submission_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    #: Always ``proposal``; carried so the composite key can name it.
    kind: Mapped[SubmissionKind] = mapped_column(
        pg_enum(SubmissionKind, "submission_kind"),
        nullable=False,
        default=SubmissionKind.PROPOSAL,
        server_default=SubmissionKind.PROPOSAL.value,
    )
    target_stix_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    #: The version proposed against. Accepting a proposal whose target has a
    #: newer version since is refused: the values were chosen against this one.
    target_modified: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: The target's owner token, so its owner finds its proposals by computing
    #: its own token for the id, and nothing reads who filed the target.
    target_owner_token: Mapped[str] = mapped_column(String(36), nullable=False)
    #: ``{path: value}`` on the allow-list, each value parsed at filing.
    changes: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    outcome: Mapped[ProposalOutcome] = mapped_column(
        pg_enum(ProposalOutcome, "proposal_outcome"),
        nullable=False,
        default=ProposalOutcome.OPEN,
        server_default=ProposalOutcome.OPEN.value,
    )
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: The owner's draft new version, filed by accepting. Unique: one proposal
    #: is taken up once.
    accepted_submission_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=True, unique=True
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["submission_id", "kind"],
            ["submissions.id", "submissions.kind"],
            ondelete="RESTRICT",
        ),
        CheckConstraint("kind = 'proposal'", name="only_proposals"),
        CheckConstraint("(outcome = 'open') = (decided_at IS NULL)", name="decided_unless_open"),
        CheckConstraint(
            "(outcome = 'accepted') = (accepted_submission_id IS NOT NULL)",
            name="accepted_names_its_version",
        ),
    )


class SubmissionTransition(Base):
    """Immutable record of every workflow state change.

    Append-only by construction: the table has no ``updated_at`` and the
    application never issues an UPDATE against it.
    """

    __tablename__ = "submission_transitions"
    __table_args__ = _WRITE_WITHOUT_READING

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    from_state: Mapped[SubmissionState | None] = mapped_column(
        pg_enum(SubmissionState, "submission_state"), nullable=True
    )
    to_state: Mapped[SubmissionState] = mapped_column(
        pg_enum(SubmissionState, "submission_state"), nullable=False
    )
    actor_org_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    actor_operator_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class SubmissionTriage(Base):
    """What the first pass found when a submission was handed to the ISAC (Phase O).

    One row per submit, keyed by the transition into ``submitted`` that it
    read, so a resubmission is read again and a crashed run never reads one
    twice. Rows are the record of what the ISAC told a member, and of every
    automated return: kept, never updated.
    """

    __tablename__ = "submission_triage"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    transition_id: Mapped[int] = mapped_column(
        ForeignKey("submission_transitions.id", ondelete="RESTRICT"), nullable=False, unique=True
    )
    #: SHA-256 over the content read, so returning the same content twice can be refused.
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    disposition: Mapped[TriageDisposition] = mapped_column(
        pg_enum(TriageDisposition, "triage_disposition"), nullable=False
    )
    #: ``[{"code", "path", "detail"}]``, as ``services.first_pass`` produced them.
    findings: Mapped[list[dict[str, str]]] = mapped_column(JSONB, nullable=False)
    #: Which rules ran: stored output says how it was made (CLAUDE.md section 5).
    rules_version: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ModelRead(Base):
    """What a model said about a submission, in shadow (Phase O slice 4, SF-96).

    One row per first-pass read, whatever came of it: findings, nothing, a
    reply that failed its schema, an error, or content skipped as above the
    provider's ceiling or over the organisation's allowance. Shown to ISAC
    reviewers only, never read by anything that decides; it is how a model's
    work is evaluated and, when a release proves bad, found and set aside --
    so it says how it was made, and it is append-only (the deny triggers,
    given by the migration).
    """

    __tablename__ = "model_reads"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('findings', 'no_findings', 'invalid_response', 'error', "
            "'skipped_above_ceiling', 'skipped_rate_limited')",
            name="outcome_known",
        ),
        CheckConstraint("provider IN ('local', 'private_endpoint')", name="provider_known"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    triage_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submission_triage.id", ondelete="RESTRICT"), nullable=False, unique=True
    )
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(30), nullable=False)
    #: The model asked for, and the one the endpoint said answered.
    model_id: Mapped[str] = mapped_column(String(200), nullable=False)
    model_reported: Mapped[str | None] = mapped_column(String(200), nullable=True)
    prompt_template: Mapped[str] = mapped_column(String(40), nullable=False)
    #: The content's most restrictive marking (``model_egress.egress_tlp``).
    content_tlp: Mapped[str] = mapped_column(String(20), nullable=False)
    outcome: Mapped[str] = mapped_column(String(30), nullable=False)
    #: ``[{"code", "object_id", "field_path", "suggested_value"}]``, typed values only.
    findings: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class StixObject(Base):
    """One version of one STIX object.

    Storage is JSONB plus a handful of extracted columns. Keeping the canonical
    form opaque means evolving the AIVS STIX extension never requires a table
    migration, and a member's object round-trips byte-for-identical rather than
    being lossily reassembled from relational columns.
    """

    __tablename__ = "stix_objects"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    stix_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    #: STIX ``modified`` timestamp; together with ``stix_id`` this identifies a
    #: specific version, which is what TAXII's ``match[version]`` filters on.
    modified: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    type: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    spec_version: Mapped[str] = mapped_column(String(10), nullable=False, default="2.1")
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    #: Which owner this version counts as, for "the same owner's versions of
    #: this object" (SF-48, SF-82, SF-85, and the feed's ``match[version]``):
    #: ``'isac'`` for the ISAC and its automation, else an HMAC of this owner
    #: *and this id* under the attribution key (``auth.attribution_key``).
    #: Equal tokens on one id mean one owner; tokens on two ids say nothing
    #: about each other, so the column cannot be used to gather one firm's
    #: objects, and SQL cannot compute one for a guessed owner. Set at ingest.
    owner_token: Mapped[str] = mapped_column(String(36), nullable=False)

    # -- Extracted for indexing and search only; ``raw`` remains canonical. --
    name: Mapped[str | None] = mapped_column(String(300), nullable=True)
    cve_id: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    cvss_score: Mapped[float | None] = mapped_column(Numeric(3, 1), nullable=True)
    # Extension 2.0 and standard STIX properties, extracted by
    # services.indexing; its docstring names the reader of each.
    remediation_category: Mapped[str | None] = mapped_column(String(40), nullable=True)
    pattern_type: Mapped[str | None] = mapped_column(String(40), nullable=True)
    valid_until: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cwe_ids: Mapped[list[str] | None] = mapped_column(ARRAY(String(20)), nullable=True)

    __table_args__ = (
        # Uniqueness is per submission, not global. A STIX object version is
        # globally unique by STIX semantics, so a global constraint looks right
        # -- but it would make one organisation's submission fail because
        # *another* organisation had already submitted an object with the same
        # id, disclosing across the member boundary that they had. Producer-
        # generated UUIDs make accidental collision negligible; a deliberate one
        # is probing, and it must not be answered. Duplicate delivery into a
        # single circle is prevented at distribution time instead, which is where
        # it actually matters.
        UniqueConstraint(
            "submission_id", "stix_id", "modified", name="uq_stix_objects_submission_version"
        ),
        CheckConstraint("spec_version = '2.1'", name="spec_version_supported"),
        CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)",
            name="cvss_score_range",
        ),
        Index("ix_stix_objects_raw_gin", "raw", postgresql_using="gin"),
    )

    submission: Mapped[Submission] = relationship(back_populates="stix_objects")


#: The schema that holds who filed what (Phase P). Its own schema, so that
#: grants can withhold it whole from a role that must never read it.
ATTRIBUTION_SCHEMA = "attribution"


class SubmissionFiler(Base):
    """Who filed a submission, and for whom (Phase P; Mike, Q16 and Q37).

    ISAC-only and treated as TLP:RED: read and written only through
    ``services.attribution``. Held apart from ``submissions`` rather than in a
    column of it, so that a query over submissions -- the member read paths
    join it everywhere -- cannot reach the submitter by accident, and so that
    a database role can be denied the whole schema.
    """

    __tablename__ = "submitters"

    #: Checked at commit: the filer is recorded before its submission's row
    #: (``attribution.record_filing``), because on the member login a filing
    #: may be inserted, and read back, only once the database knows whose it
    #: is (R32).
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT", deferrable=True, initially="DEFERRED"),
        primary_key=True,
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    #: The person who filed it in the submitter's name; null for a machine.
    created_by_operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=True
    )
    #: The ISAC analyst who filed it for the member (SF-68).
    filed_by_operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=True
    )
    #: SHA-256 of the member's consent: the forwarded mail, or the click. The
    #: artefact itself stays with the ISAC; this binds the filing to it. One
    #: member's proxy filings would share nothing else, so it is held here.
    proxy_consent_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "(filed_by_operator_id IS NULL) = (proxy_consent_sha256 IS NULL)",
            name="proxy_filing_has_consent",
        ),
        {"schema": ATTRIBUTION_SCHEMA},
    )


class Distribution(Base):
    """Materialised visibility: this object is readable in this circle from this instant.

    This table is the single reason TAXII pagination stays correct across
    embargo lifts. ``date_added`` is stamped when the object becomes visible *to
    this circle* -- distribution time, or embargo release time if that is later
    -- so a member's ``added_after`` cursor never skips content that became
    visible after they last polled. Computing visibility dynamically instead
    would make ``date_added`` non-monotonic and silently drop objects from
    members' feeds.
    """

    __tablename__ = "distributions"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    stix_object_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("stix_objects.id", ondelete="RESTRICT"), nullable=False
    )
    circle_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("circles.id", ondelete="RESTRICT"), nullable=False
    )
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    date_added: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    #: Monotonic insertion order, used as the *tiebreaker* within a single
    #: ``date_added`` value for keyset pagination. This must not be the primary
    #: key: the primary key is a random UUID, and a random tiebreaker breaks the
    #: no-skip guarantee. When many rows share one ``date_added`` -- which is
    #: exactly what an embargo release of a batch produces, all stamped with the
    #: single ``release_at`` truncated to the same millisecond -- a random
    #: tiebreaker lets a row committed after a member paged past that millisecond
    #: sort *below* the cursor and be silently skipped. An identity sequence
    #: increases with insertion order, so the sort key only ever moves forward.
    #:
    #: This makes same-batch skips impossible, and nothing more. Identity values
    #: are assigned at INSERT, not at COMMIT, so ``seq`` orders inserts, not
    #: visibility: two concurrent distributions can commit in the opposite order
    #: to the one they inserted in, and a member polling between the commits is
    #: issued a cursor past the batch that commits last. This comment once said
    #: the single-transaction rule closed that; it closes it within one batch
    #: only. Across batches, ``services.publication`` does.
    seq: Mapped[int] = mapped_column(BigInteger, Identity(), nullable=False, unique=True)

    __table_args__ = (
        UniqueConstraint(
            "stix_object_id", "circle_id", name="uq_distributions_stix_object_id_circle_id"
        ),
        # The keyset-pagination index. Column order mirrors the ORDER BY in
        # taxii.queries exactly; changing one without the other silently turns
        # every member poll into a sequential scan.
        Index("ix_distributions_circle_paging", "circle_id", "date_added", "seq"),
    )


class Embargo(TimestampMixin, Base):
    """Release control for a submission.

    The scheduler that flips ``status`` is a convenience, not the enforcement
    point: visibility is gated at read time on ``distributions.date_added``. If
    the scheduler dies, nothing leaks early and the backlog self-heals on
    restart.
    """

    __tablename__ = "embargoes"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=False, unique=True
    )
    policy: Mapped[EmbargoPolicy] = mapped_column(
        pg_enum(EmbargoPolicy, "embargo_policy"), nullable=False
    )
    status: Mapped[EmbargoStatus] = mapped_column(
        pg_enum(EmbargoStatus, "embargo_status"), nullable=False, default=EmbargoStatus.PENDING
    )
    release_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    released_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    coordination_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: The vendor an editor named as the party to a coordinated embargo: the one
    #: organisation that may say it is ready to publish (Q53). Kept when a hold
    #: makes the embargo manual, so an extension can put it back on its backstop.
    vendor_org_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    #: When that vendor said it was ready. A signal to the editors, never a
    #: release: only an editor, or the backstop's clock, makes content readable.
    vendor_ready_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        # A coordinated embargo has a backstop, so it is a timer as far as the
        # clock is concerned: content becomes readable at release_at whether or
        # not the vendor ever answers.
        CheckConstraint(
            "(policy NOT IN ('timer', 'coordinated')) OR (release_at IS NOT NULL)",
            name="timer_requires_release_at",
        ),
        CheckConstraint(
            "(policy <> 'coordinated') OR (vendor_org_id IS NOT NULL)",
            name="coordinated_names_a_vendor",
        ),
        CheckConstraint(
            "(vendor_ready_at IS NULL) OR (vendor_org_id IS NOT NULL)",
            name="vendor_ready_needs_a_vendor",
        ),
        CheckConstraint(
            "(status NOT IN ('released', 'lifted_early')) OR (released_at IS NOT NULL)",
            name="released_has_timestamp",
        ),
    )

    submission: Mapped[Submission] = relationship(back_populates="embargo")


class Acknowledgment(Base):
    """Evidence that a member received, acknowledged, or acted on a submission.

    ``RETRIEVED`` rows are written by the server when content is actually
    delivered; the rest are member assertions. This is the table a regulator
    would be shown.
    """

    __tablename__ = "acknowledgments"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=False
    )
    ack_type: Mapped[AckType] = mapped_column(pg_enum(AckType, "ack_type"), nullable=False)
    via: Mapped[AckVia] = mapped_column(pg_enum(AckVia, "ack_via"), nullable=False)
    #: Certificate fingerprint or operator id that produced the acknowledgment.
    actor_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Date-bucket used to collapse automatic retrieval receipts to one row per
    #: org per submission per day. Without it a member polling every minute
    #: would write 1,440 rows a day per object and drown the useful signal.
    dedupe_day: Mapped[dt.date | None] = mapped_column(nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )

    #: The writing transaction's id. The receipts stream (``services.audit_stream``)
    #: pages on ``(xact_id, id)`` and serves only rows below the oldest
    #: transaction still running: ``id`` alone comes from a sequence, so a
    #: transaction holding a lower id can commit after a reader has passed it,
    #: and the row would never be delivered (CLAUDE.md section 5, keyset).
    xact_id: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text(_CURRENT_XACT_ID)
    )

    __table_args__ = (
        # `via` is part of the key: a portal read on a day the member's TAXII
        # client already polled is a different fact (a person looked), and
        # without it the second was silently absorbed (SF-51).
        UniqueConstraint(
            "org_id",
            "submission_id",
            "ack_type",
            "via",
            "dedupe_day",
            name="uq_acknowledgments_daily_dedupe",
        ),
        Index("ix_acknowledgments_submission_org", "submission_id", "org_id"),
        Index("ix_acknowledgments_stream", "xact_id", "id"),
        # The member login records a retrieval and reads no receipt (slice 3e).
        _WRITE_WITHOUT_READING,
    )


class InboundEmail(Base):
    """One message read from the email-to-draft mailbox, and what became of it.

    Keyed on the digest of the message as fetched, so a message read twice (a
    run that recorded it and stopped before moving it, or two processes polling
    one mailbox) is recognised: the second insert waits on the unique index and
    fails, and nothing is filed twice. Holds no content: the mailbox keeps the
    message, moved to the accepted or refused folder, and the draft keeps what
    was accepted. Deliberately no submission id: the draft's audit row records
    its creation, and a second plain link between an organisation and a filing
    is what Phase P keeps out of the database.
    """

    __tablename__ = "inbound_emails"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    message_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    received_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    outcome: Mapped[str] = mapped_column(String(20), nullable=False)
    #: The refusal's code; ``None`` when accepted.
    reason: Mapped[str | None] = mapped_column(String(40), nullable=True)
    #: The sender's organisation and person, once the sender is known: the
    #: hourly allowance counts accepted rows per organisation.
    org_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=True
    )
    operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=True
    )

    __table_args__ = (
        CheckConstraint("outcome IN ('accepted', 'refused')", name="outcome_valid"),
        CheckConstraint("(outcome = 'accepted') = (reason IS NULL)", name="refusal_has_reason"),
        CheckConstraint(
            "outcome <> 'accepted' OR (org_id IS NOT NULL AND operator_id IS NOT NULL)",
            name="accepted_has_sender",
        ),
        Index("ix_inbound_emails_org_received", "org_id", "received_at"),
    )


class TaxiiStatus(Base):
    """A TAXII 2.1 status resource tracking an asynchronous object POST."""

    __tablename__ = "taxii_status"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    submission_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=True
    )
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    total_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    success_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failure_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    pending_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    successes: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    failures: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    pendings: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    request_timestamp: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (CheckConstraint("status IN ('pending', 'complete')", name="status_valid"),)


class Webhook(TimestampMixin, Base):
    """A member's registered notification endpoint."""

    __tablename__ = "webhooks"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    url: Mapped[str] = mapped_column(Text, nullable=False)
    #: HMAC key the receiver uses to verify payload authenticity. The plaintext
    #: is shown to the member exactly once, at creation, and sealed by
    #: ``auth.secretbox`` thereafter, bound to this webhook's id.
    hmac_secret_encrypted: Mapped[bytes] = mapped_column(nullable=False)
    events: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    __table_args__ = (CheckConstraint("url LIKE 'https://%'", name="url_https_only"),)


class WebhookDelivery(Base):
    """One notification queued for one webhook, and how its delivery went.

    Written inside the transaction that made content visible, which is what
    makes notification durable: a process that dies before delivering has still
    recorded that it owes one, and the dispatcher picks it up on restart. The
    alternative -- firing after commit and hoping -- loses exactly the
    notifications that matter, since a crash mid-distribution is when a member
    most needs telling.
    """

    __tablename__ = "webhook_deliveries"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    webhook_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("webhooks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event: Mapped[str] = mapped_column(String(80), nullable=False)
    #: The contentless notification body. Carries identifiers and nothing else --
    #: no title, no TLP, no object content. See ``notify.events``.
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb")
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: When the dispatcher may next try. Null means "as soon as possible".
    next_attempt_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    response_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    delivered_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        # The dispatcher's drain query: undelivered, due, oldest first.
        Index(
            "ix_webhook_deliveries_pending",
            "next_attempt_at",
            "id",
            postgresql_where=text("delivered_at IS NULL"),
        ),
        _WRITE_WITHOUT_READING,
    )


class SectorEvent(Base):
    """A sector event: one of the ISAC's canonical vulnerabilities, pinned while it lasts.

    Several a year, an advisory is revised all day while every member works the
    same problem. Pinning it puts the one living advisory at the top of every
    entitled member's dashboard, and marks every notice about it, so a member
    reads the current version rather than hunting for it. An editor opens and
    closes it; the vulnerability itself is versioned as usual.
    """

    __tablename__ = "sector_events"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    vulnerability_stix_id: Mapped[str] = mapped_column(String(100), nullable=False)
    opened_by_operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), nullable=True
    )
    opened_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    closed_by_operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), nullable=True
    )
    closed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        # One open event per vulnerability: two pins on one advisory is one
        # event recorded twice, and closing one would leave the other.
        Index(
            "uq_sector_events_one_open",
            "vulnerability_stix_id",
            unique=True,
            postgresql_where=text("closed_at IS NULL"),
        ),
    )


class PendingNotice(Base):
    """A visibility notice held for an organisation's next digest.

    One row per organisation and *subject*: a vulnerability's STIX id when the
    submission versions one, else the submission itself. Versions of one
    advisory arriving inside a window update the row rather than adding one,
    so a sector event revised all afternoon is one line in the digest. Deleted
    when the digest is queued; never a record of what was read.
    """

    __tablename__ = "pending_notices"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    subject: Mapped[str] = mapped_column(String(120), nullable=False)
    #: The latest submission that made the subject visible to the organisation.
    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="CASCADE"), nullable=False
    )
    collection_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("taxii_collections.id", ondelete="CASCADE"), nullable=False
    )
    visible_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: How many submissions about the subject this window coalesced.
    versions: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint("org_id", "subject", name="uq_pending_notices_org_subject"),
        _WRITE_WITHOUT_READING,
    )


class EmailDelivery(Base):
    """One digest email queued for one organisation's mailbox, and how it went.

    Queued in the transaction that built the digest, drained by the email
    dispatcher, retried with backoff like a webhook delivery. The body is the
    contentless digest and nothing else.
    """

    __tablename__ = "email_deliveries"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    recipient: Mapped[str] = mapped_column(String(320), nullable=False)
    subject: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    delivered_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        Index(
            "ix_email_deliveries_pending",
            "next_attempt_at",
            "id",
            postgresql_where=text("delivered_at IS NULL"),
        ),
    )


class PortalSession(Base):
    """A logged-in analyst's browser session.

    Only the SHA-256 of the session token is stored, so a database disclosure
    does not hand an attacker live sessions. ``cert_fingerprint`` binds the
    session to the organisation's transport certificate: presenting a stolen
    cookie from outside that org's network path fails the per-request check in
    ``auth.sessions``.
    """

    __tablename__ = "portal_sessions"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    operator_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    #: NOT NULL: an unbound session would be a cookie that authenticates on its
    #: own, which is the opposite of what this column exists for.
    #: The client certificate a certificate-bound session is tied to; ``None``
    #: for an SSO session, which is tied to the IdP subject and a device instead.
    cert_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: An SSO session's identity: the member issuer and subject it signed in as.
    idp_issuer: Mapped[str | None] = mapped_column(String(500), nullable=True)
    idp_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
    #: SHA-256 of the device cookie the SSO session was established with.
    device_cookie_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    #: The IdP's ``amr`` claim at sign-in: how the person authenticated, for
    #: the evidence pack's "which factor" question.
    amr: Mapped[list[str] | None] = mapped_column(ARRAY(String(40)), nullable=True)
    csrf_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    source_ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(400), nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    revoked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(f"token_hash ~ '{_SHA256_HEX}'", name="token_hash_format"),
        # Exactly one binding: a certificate, or an IdP subject on a device.
        # A row with neither would be a cookie alone; a row with both would be
        # two session kinds at once, and each resolver checks only its own.
        CheckConstraint(
            "(cert_fingerprint IS NOT NULL AND idp_issuer IS NULL AND idp_subject IS NULL "
            "AND device_cookie_hash IS NULL) OR (cert_fingerprint IS NULL "
            "AND idp_issuer IS NOT NULL AND idp_subject IS NOT NULL "
            "AND device_cookie_hash IS NOT NULL)",
            name="exactly_one_binding",
        ),
    )


class DetectionState(Base):
    """When each (rule, subject) last raised a detection, so it raises once per window.

    Without it a rule evaluated every minute over a ten-minute window would
    raise the same burst ten times, and an alert that repeats itself is an alert
    people learn to ignore.
    """

    __tablename__ = "detection_state"

    rule: Mapped[str] = mapped_column(String(80), primary_key=True)
    subject: Mapped[str] = mapped_column(String(200), primary_key=True)
    last_raised_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SubmissionMilestone(Base):
    """A telemetry milestone already announced to a submission's submitter.

    So "your submission reached 10 organisations" is sent once, not on every
    pass. Holds no content: which submission, which milestone, when.
    """

    __tablename__ = "submission_milestones"

    submission_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("submissions.id", ondelete="CASCADE"), primary_key=True
    )
    milestone: Mapped[str] = mapped_column(String(40), primary_key=True)
    reached_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class CountSubject(StrEnum):
    """What a published count describes."""

    #: Members' VEX statuses on one distributed vulnerability, for ISAC reviewers.
    POSTURE = "posture"
    #: Reach and receipts of one distributed submission, for its submitter.
    TELEMETRY = "telemetry"


class CountSnapshot(Base):
    """The k-anonymous counts last published for one subject (R2-C1).

    Counts read live could be subtracted. Read before and after one firm's
    posture write, or around an editor suspending a firm, a count that moves by
    one says what that firm did. So readers get this snapshot, and
    ``services.count_snapshots`` replaces it only once at least K organisations'
    contributions differ from it. One firm's change then never moves a
    published number alone.

    ``basis`` maps each counted organisation's id to its contribution (a
    posture status, or the receipt types it holds). The counts are derived from
    it, and the next snapshot is compared with it organisation by organisation:
    comparing totals would miss two changes that cancel. It is never served,
    and offboarding removes the organisation from it.
    """

    __tablename__ = "count_snapshots"
    __table_args__ = (
        CheckConstraint("subject_kind IN ('posture', 'telemetry')", name="count_subject_known"),
    )

    subject_kind: Mapped[str] = mapped_column(String(20), primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    taken_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    basis: Mapped[dict[str, str]] = mapped_column(JSONB, nullable=False)


class InstanceControl(Base):
    """Instance-wide switches an incident needs. Exactly one row, id 1.

    ``distribution_paused`` is the stop button: while it is set, nothing is
    published and nothing is served. Both halves matter. Refusing new
    publications alone does not stop an embargo stamped days ago from becoming
    visible when its time arrives -- visibility is the clock, not a writer -- so
    the read-side visibility clause consults this row too.
    """

    __tablename__ = "instance_controls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    distribution_paused: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    paused_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    paused_by_operator_id: Mapped[uuid.UUID | None] = mapped_column()
    pause_reason: Mapped[str | None] = mapped_column(Text)
    #: How long a coordinated embargo holds when the editor gives no backstop
    #: date. A system admin changes it (Q53: 30 days by default, adjustable).
    coordinated_backstop_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=30, server_default=text("30")
    )

    __table_args__ = (
        CheckConstraint("id = 1", name="single_row"),
        CheckConstraint(
            "coordinated_backstop_days BETWEEN 1 AND 365", name="coordinated_backstop_in_range"
        ),
    )


class AuditLog(Base):
    """Append-only record of every security-relevant action.

    Deliberately has **no foreign keys** -- see the module docstring. Immutability
    is enforced in the database by a trigger that raises on UPDATE, DELETE, and
    TRUNCATE, and belt-and-braces by granting the application's role only INSERT
    and SELECT. Both are created in the initial migration.
    """

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )
    actor_type: Mapped[str] = mapped_column(String(30), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    org_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    resource_type: Mapped[str | None] = mapped_column(String(60), nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    outcome: Mapped[str] = mapped_column(String(20), nullable=False, default="success")
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    #: The writing transaction's id. The audit stream (``services.audit_stream``)
    #: pages on ``(xact_id, id)`` and serves only rows below the oldest
    #: transaction still running: ``id`` alone comes from a sequence, so a
    #: transaction holding a lower id can commit after a reader has passed it,
    #: and the row would never be delivered (CLAUDE.md section 5, keyset).
    xact_id: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text(_CURRENT_XACT_ID)
    )

    __table_args__ = (
        CheckConstraint(
            "actor_type IN ('organization', 'operator', 'system', 'anonymous')",
            name="actor_type_valid",
        ),
        CheckConstraint("outcome IN ('success', 'failure', 'denied')", name="outcome_valid"),
        Index("ix_audit_log_org_at", "org_id", "at"),
        Index("ix_audit_log_stream", "xact_id", "id"),
        _WRITE_WITHOUT_READING,
    )


class AuditStreamModeChange(Base):
    """Each choice of what the audit stream serves of its own reading. Append-only.

    A history, not a flag: an ``audit.read`` row is served when the mode in
    force at *its* ``xact_id`` was ``full`` (``services.audit_stream``).
    Everything the stream serves lies below the horizon, so the served
    sequence is a function of immutable rows. A cursor issued before a change
    continues, and an export from genesis after it reproduces every hash
    exported before it. A flag read at serve time would re-sort history, and
    the chain an auditor kept would no longer match. No row means
    ``condensed``.
    """

    __tablename__ = "audit_stream_modes"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    mode: Mapped[str] = mapped_column(String(20), nullable=False)
    xact_id: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text(_CURRENT_XACT_ID)
    )
    changed_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    changed_by_operator_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        CheckConstraint("mode IN ('full', 'condensed')", name="mode_known"),
        Index("ix_audit_stream_modes_xact", "xact_id", "id"),
    )


class OrgPosture(Base):
    """One organisation's VEX status for one vulnerability (SF-70).

    Private to that organisation: no other member and no one at the ISAC reads
    a row. The ISAC and submitters see counts, suppressed below k. A table
    rather than STIX because no STIX object holds a private per-organisation
    assertion that is never distributed.
    """

    __tablename__ = "org_postures"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid(), default=uuid.uuid4
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    vulnerability_stix_id: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[PostureStatus] = mapped_column(
        pg_enum(PostureStatus, "posture_status"), nullable=False
    )
    #: VEX: why a ``not_affected`` product is not affected.
    justification: Mapped[VexJustification | None] = mapped_column(
        pg_enum(VexJustification, "vex_justification"), nullable=True
    )
    #: VEX: how the vulnerability does or does not reach this estate.
    impact_statement: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: VEX: what the organisation is doing about an ``affected`` product.
    action_statement: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: VEX: the products the statement is about, as the organisation names them
    #: (a PURL, a CPE, or a plain name). Empty means its estate as a whole.
    products: Mapped[list[str]] = mapped_column(
        ARRAY(String(200)), nullable=False, default=list, server_default=text("'{}'")
    )
    detection_deployed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    #: Ours: when the organisation last confirmed the posture holds. Written by
    #: the server when the member says it validated, never supplied as a time.
    validated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: Ours: the organisation's own note on what it checked.
    evidence_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_by_operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    __table_args__ = (
        UniqueConstraint("org_id", "vulnerability_stix_id", name="uq_org_postures_org_vuln"),
        Index("ix_org_postures_vuln", "vulnerability_stix_id"),
        # VEX's own rules, held by the database so an export is always a valid
        # VEX document: a justification only explains not_affected, a
        # not_affected statement says why, and an affected one says what is
        # being done (OpenVEX 0.2.0, "Status Justifications" and
        # "action_statement").
        CheckConstraint(
            "justification IS NULL OR status = 'not_affected'",
            name="justification_only_when_not_affected",
        ),
        CheckConstraint(
            "status <> 'not_affected' OR justification IS NOT NULL OR impact_statement IS NOT NULL",
            name="not_affected_says_why",
        ),
        CheckConstraint(
            "status <> 'affected' OR action_statement IS NOT NULL",
            name="affected_says_what_is_done",
        ),
    )


# ---------------------------------------------------------------------------
# Text documents (Phase I)
# ---------------------------------------------------------------------------
class Document(Base):
    """A text document an organisation shares with the principals it names.

    Its body lives in ``document_versions``, sealed under the document's own
    key (``dek_sealed``, itself sealed under the instance key with the
    document's id). The member login is granted nothing on this table or its
    siblings: every read and write goes through ``services.documents`` on the
    staff login, keyed on the caller's grant. ``owner_org_id`` is shown to the
    document's grantees, who were named by that owner; to nobody else.
    """

    __tablename__ = "documents"
    __table_args__ = (
        # The link to the report a finish filed is written once, by the finish,
        # and is what the artifact route authorises through: nothing a bundle
        # says can point a reader at a document. Both halves or neither, every
        # finished document has one, and only a finished document (or one
        # archived after finishing) does.
        CheckConstraint(
            "(report_submission_id IS NULL) = (finished_version_number IS NULL)",
            name="report_link_complete",
        ),
        CheckConstraint(
            "state <> 'finished' OR report_submission_id IS NOT NULL",
            name="finished_has_report",
        ),
        CheckConstraint(
            "report_submission_id IS NULL OR state IN ('finished', 'archived')",
            name="report_only_once_finished",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    owner_org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    author_operator_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=False
    )
    state: Mapped[DocumentState] = mapped_column(
        pg_enum(DocumentState, "document_state"), nullable=False
    )
    tlp: Mapped[TLP] = mapped_column(pg_enum(TLP, "tlp"), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    abstract: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: The document's key, sealed under the instance key (``SecretPurpose.DOCUMENT_KEY``).
    dek_sealed: Mapped[bytes] = mapped_column(nullable=False)
    #: Bumped by every change, and compared on save: a stale save is a 409.
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    #: The submission its finish filed (I3), whose distribution decides who
    #: may fetch the finished body. Unique: one report per document.
    report_submission_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("submissions.id", ondelete="RESTRICT"), nullable=True, unique=True
    )
    #: The version the report's reference hashes and the artifact route serves.
    finished_version_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DocumentVersion(Base):
    """One saved body of a document: immutable, hashed, sealed under its key.

    Append-only (the deny triggers). The hash is over the plaintext, so it is
    what the evidence pack and the finished report's ``artifact.hashes`` cite.
    """

    __tablename__ = "document_versions"
    __table_args__ = (UniqueConstraint("document_id", "number", name="one_number_per_document"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    document_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("documents.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    number: Mapped[int] = mapped_column(Integer, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    #: Sealed under the DEK as ``document-version:<document>:<number>``.
    body_sealed: Mapped[bytes] = mapped_column(nullable=False)
    author_operator_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DocumentComment(Base):
    """A comment on a version, readable with ``view``; kept after its author's grant ends.

    Append-only: a comment is never edited or deleted. If the portal ever needs
    "retract", that is a new row saying so, not a change to this one. Not part
    of the version's hash, which the evidence pack cites for the body alone.
    """

    __tablename__ = "document_comments"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    document_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("documents.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    #: Sealed under the DEK as ``document-comment:<document>:<comment>``.
    body_sealed: Mapped[bytes] = mapped_column(nullable=False)
    author_operator_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class DocumentGrant(Base):
    """A named principal's access to one document. Documents only (SF-2).

    Ends when revoked, when it expires (judged at read time, never by a
    sweeper), when its organisation is not active, or -- for a grant to a
    person -- when that person is no longer active.
    """

    __tablename__ = "document_grants"
    __table_args__ = (
        CheckConstraint(
            "(principal_type = 'organization' AND principal_org_id IS NOT NULL "
            "AND principal_operator_id IS NULL) OR (principal_type = 'operator' "
            "AND principal_operator_id IS NOT NULL AND principal_org_id IS NULL)",
            name="one_principal",
        ),
        CheckConstraint("(revoked_at IS NULL) = (revoked_by IS NULL)", name="revocation_says_why"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    document_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("documents.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    principal_type: Mapped[GrantPrincipal] = mapped_column(
        pg_enum(GrantPrincipal, "grant_principal"), nullable=False
    )
    principal_org_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    principal_operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    permission: Mapped[DocumentPermission] = mapped_column(
        pg_enum(DocumentPermission, "document_permission"), nullable=False
    )
    expires_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    granted_by_operator_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=False
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    revoked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: Who or what ended it: an operator's id, ``finished``, or ``offboarded``.
    revoked_by: Mapped[str | None] = mapped_column(String(80), nullable=True)


class DocumentRead(Base):
    """A receipt: an organisation's person or machine read a version. Append-only."""

    __tablename__ = "document_reads"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    document_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("documents.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    operator_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=True
    )
    read_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class OrgSharingCode(Base):
    """The code a firm gives another so that firm can share documents with it (Phase I).

    Being findable is the recipient's choice: a document's owner names another
    firm only by the code that firm handed over, never by guessing a slug or
    learning an id. Only the code's SHA-256 is kept; the code itself is shown
    once, to the org admin who rotated it. Rotating replaces it, so a firm can
    stop being findable by whoever held the old one; grants already made stand.
    A table of its own, not a column: the member login reads ``organizations``
    and is granted nothing here.
    """

    __tablename__ = "org_sharing_codes"

    org_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), primary_key=True
    )
    code_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    rotated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    rotated_by_operator_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("operators.id", ondelete="RESTRICT"), nullable=False
    )


class ClaimKey(Base):
    """The key member transactions' claims are signed with (R32, ``db.row_security``).

    One row. The member login holds nothing here; the staff login reads the
    key through ``aivs_guard.claim_signing_key()``, and the policies verify
    with the pads, so HMAC-SHA256 needs only the built-in ``sha256``.
    """

    __tablename__ = "claim_key"

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    inner_pad: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    outer_pad: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)

    __table_args__ = (
        CheckConstraint("id = 1", name="single_row"),
        CheckConstraint("length(key) = 32", name="key_is_32_bytes"),
        CheckConstraint(
            "length(inner_pad) = 64 AND length(outer_pad) = 64", name="pads_are_one_block"
        ),
        {"schema": "aivs_guard"},
    )
