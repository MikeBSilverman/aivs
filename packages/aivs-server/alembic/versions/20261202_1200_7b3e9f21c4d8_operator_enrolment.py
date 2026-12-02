"""An invited person enrols through a one-time link, so nobody hands them credentials.

Revision ID: 7b3e9f21c4d8
Revises: c41d8e2a6f30
Created: 2026-12-02 12:00:00+00:00

Until now operators were created only from the host (the bootstrap command)
or by a first SSO sign-in, always as an analyst, so a member firm could not
have an auditor at all (threat model R21) and nobody could add or remove a
person in the app (L-P1). An invitation now creates the person with no
password and a one-time link, kept only as its SHA-256 with an expiry; the
person sets their own password and second factor through it, on their firm's
certificate. Whoever invited them never holds their credentials, which is
why the link is not simply a password the inviter chooses.

The check keeps the two columns together and refuses a password beside a
pending link: an invited person has no credential until they set one.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "7b3e9f21c4d8"
down_revision: str | None = "c41d8e2a6f30"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "operators", sa.Column("enrolment_token_sha256", sa.String(length=64), nullable=True)
    )
    op.add_column(
        "operators",
        sa.Column("enrolment_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_unique_constraint(
        op.f("uq_operators_enrolment_token_sha256"), "operators", ["enrolment_token_sha256"]
    )
    op.create_check_constraint(
        op.f("ck_operators_enrolment_pending_has_no_password"),
        "operators",
        "(enrolment_token_sha256 IS NULL) = (enrolment_expires_at IS NULL) "
        "AND (enrolment_token_sha256 IS NULL OR password_hash IS NULL)",
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f("ck_operators_enrolment_pending_has_no_password"), "operators", type_="check"
    )
    op.drop_constraint(
        op.f("uq_operators_enrolment_token_sha256"), "operators", type_="unique"
    )
    op.drop_column("operators", "enrolment_expires_at")
    op.drop_column("operators", "enrolment_token_sha256")
