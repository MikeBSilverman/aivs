"""Mail-domain changes from Salesforce wait for staff approval (Q44).

Revision ID: 5e0a7c2d9b14
Revises: 24fbdc0f19a9
Created: 2026-12-01 20:00:00+00:00

Q41 made a member's mail domains decide where its people's mail is filed and
which SSO identities may link to it. Q44 reads those domains from the ISAC's
Salesforce, so an edit there would otherwise decide both. Mike's answer: the
hourly sync proposes, and membership staff approve each change.

- ``organizations.salesforce_account_id``: the one Account the sync reads for
  an organisation, set by membership staff. Unique, so two organisations
  cannot read one Account's domains; 18 characters, the case-safe form.
- ``mail_domain_changes``: what the sync would add or remove. One change is
  open at most once (``uq_mail_domain_changes_one_open``). An open rejection
  is what stops the sync proposing the same change every hour. The checks tie
  ``status`` to who decided it and to whether it is still open.

Neither is granted to the member login: the sync and the approval are staff
side (``services.mail_domain_changes``).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "5e0a7c2d9b14"
down_revision: str | None = "24fbdc0f19a9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_KIND = postgresql.ENUM("add", "remove", name="mail_domain_change_kind", create_type=False)
_STATUS = postgresql.ENUM(
    "pending",
    "conflict",
    "approved",
    "rejected",
    "withdrawn",
    name="mail_domain_change_status",
    create_type=False,
)
_DOMAIN_FORMAT = (
    "domain ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'"
)


def upgrade() -> None:
    op.add_column(
        "organizations", sa.Column("salesforce_account_id", sa.String(length=18), nullable=True)
    )
    op.create_unique_constraint(
        op.f("uq_organizations_salesforce_account_id"), "organizations", ["salesforce_account_id"]
    )
    op.create_check_constraint(
        op.f("ck_organizations_salesforce_account_format"),
        "organizations",
        "salesforce_account_id ~ '^[A-Za-z0-9]{18}$'",
    )
    for kind in (_KIND, _STATUS):
        kind.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "mail_domain_changes",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("kind", _KIND, nullable=False),
        sa.Column("status", _STATUS, nullable=False),
        sa.Column("proposed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by_operator_id", sa.Uuid(), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(_DOMAIN_FORMAT, name=op.f("ck_mail_domain_changes_domain_format")),
        sa.CheckConstraint(
            "(status IN ('approved', 'rejected')) = (decided_at IS NOT NULL)",
            name=op.f("ck_mail_domain_changes_decided_iff_staff_decided"),
        ),
        sa.CheckConstraint(
            "(decided_at IS NULL) = (decided_by_operator_id IS NULL)",
            name=op.f("ck_mail_domain_changes_decided_names_who"),
        ),
        sa.CheckConstraint(
            "(status IN ('pending', 'conflict') AND closed_at IS NULL)"
            " OR (status IN ('approved', 'withdrawn') AND closed_at IS NOT NULL)"
            " OR status = 'rejected'",
            name=op.f("ck_mail_domain_changes_open_matches_status"),
        ),
        sa.CheckConstraint(
            "status <> 'conflict' OR kind = 'add'",
            name=op.f("ck_mail_domain_changes_only_additions_conflict"),
        ),
        sa.ForeignKeyConstraint(
            ["decided_by_operator_id"],
            ["operators.id"],
            name=op.f("fk_mail_domain_changes_decided_by_operator_id_operators"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["organizations.id"],
            name=op.f("fk_mail_domain_changes_org_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_mail_domain_changes")),
    )
    op.create_index(
        op.f("ix_mail_domain_changes_org_id"), "mail_domain_changes", ["org_id"], unique=False
    )
    op.create_index(
        "uq_mail_domain_changes_one_open",
        "mail_domain_changes",
        ["org_id", "domain", "kind"],
        unique=True,
        postgresql_where=sa.text("closed_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index(
        "uq_mail_domain_changes_one_open",
        table_name="mail_domain_changes",
        postgresql_where=sa.text("closed_at IS NULL"),
    )
    op.drop_index(op.f("ix_mail_domain_changes_org_id"), table_name="mail_domain_changes")
    op.drop_table("mail_domain_changes")
    for kind in (_STATUS, _KIND):
        kind.drop(op.get_bind(), checkfirst=True)
    op.drop_constraint(
        op.f("ck_organizations_salesforce_account_format"), "organizations", type_="check"
    )
    op.drop_constraint(
        op.f("uq_organizations_salesforce_account_id"), "organizations", type_="unique"
    )
    op.drop_column("organizations", "salesforce_account_id")
