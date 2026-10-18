"""Proposals: values another firm suggests for an object it can read (Phase I, slice I4; SF-103).

Revision ID: 9c2e2f74cf50
Revises: 75d26d54fc8b
Created: 2026-10-17 19:00:00+00:00

Only the owner versions an object (SF-48), so a vendor who knows "fixed in
4.2.1" for a member's advisory had no way to say so but a side channel. A
proposal is an ordinary submission of kind ``proposal``: filed, attributed
and anonymous like any filing, read by its proposer, the object's owner and
ISAC reviewers, and taken up by the owner filing its own new version.

- ``submissions.kind``, a new type (so no autocommit block: nothing in this
  transaction uses a value added to an existing type). Existing rows are
  ``content``.
- ``proposal_never_leaves_draft``: a proposal is a draft or withdrawn, for any
  writer, so none can be submitted, validated or distributed.
- ``submission_proposals`` holds what a proposal proposes, one row per
  proposal (its primary key is the submission). Its composite key to
  ``(submissions.id, submissions.kind)``, through the new unique pair, admits
  only a submission of kind ``proposal``; ``only_proposals`` pins the column.
  The values are kept here rather than as ``stix_objects`` rows, so nothing
  that reads objects can meet one.
- The outcome's shape is held by checks: decided unless open, and accepted if
  and only if it names the owner's new version, which is unique.

The member login is granted nothing on ``submission_proposals``: filing,
reading and deciding are staff side (``services.proposals``).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "9c2e2f74cf50"
down_revision: str | None = "75d26d54fc8b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_KIND = postgresql.ENUM("content", "proposal", name="submission_kind", create_type=False)
_OUTCOME = postgresql.ENUM(
    "open", "accepted", "declined", "withdrawn", name="proposal_outcome", create_type=False
)


def upgrade() -> None:
    for kind in (_KIND, _OUTCOME):
        kind.create(op.get_bind(), checkfirst=True)
    op.add_column(
        "submissions",
        sa.Column("kind", _KIND, server_default="content", nullable=False),
    )
    op.create_unique_constraint(op.f("uq_submissions_id_kind"), "submissions", ["id", "kind"])
    op.create_check_constraint(
        op.f("ck_submissions_proposal_never_leaves_draft"),
        "submissions",
        "kind <> 'proposal' OR state IN ('draft', 'withdrawn')",
    )
    op.create_table(
        "submission_proposals",
        sa.Column("submission_id", sa.Uuid(), nullable=False),
        sa.Column("kind", _KIND, server_default="proposal", nullable=False),
        sa.Column("target_stix_id", sa.String(length=100), nullable=False),
        sa.Column("target_modified", sa.DateTime(timezone=True), nullable=False),
        sa.Column("target_owner_token", sa.String(length=36), nullable=False),
        sa.Column("changes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("outcome", _OUTCOME, server_default="open", nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("accepted_submission_id", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "kind = 'proposal'", name=op.f("ck_submission_proposals_only_proposals")
        ),
        sa.CheckConstraint(
            "(outcome = 'open') = (decided_at IS NULL)",
            name=op.f("ck_submission_proposals_decided_unless_open"),
        ),
        sa.CheckConstraint(
            "(outcome = 'accepted') = (accepted_submission_id IS NOT NULL)",
            name=op.f("ck_submission_proposals_accepted_names_its_version"),
        ),
        sa.ForeignKeyConstraint(
            ["submission_id", "kind"],
            ["submissions.id", "submissions.kind"],
            name=op.f("fk_submission_proposals_submission_id_kind"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["accepted_submission_id"],
            ["submissions.id"],
            name=op.f("fk_submission_proposals_accepted_submission_id"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("submission_id", name=op.f("pk_submission_proposals")),
        sa.UniqueConstraint(
            "accepted_submission_id", name=op.f("uq_submission_proposals_accepted_submission_id")
        ),
    )
    op.create_index(
        op.f("ix_submission_proposals_target_stix_id"),
        "submission_proposals",
        ["target_stix_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_submission_proposals_target_stix_id"), table_name="submission_proposals")
    op.drop_table("submission_proposals")
    op.drop_constraint(
        op.f("ck_submissions_proposal_never_leaves_draft"), "submissions", type_="check"
    )
    op.drop_constraint(op.f("uq_submissions_id_kind"), "submissions", type_="unique")
    op.drop_column("submissions", "kind")
    for kind in (_OUTCOME, _KIND):
        kind.drop(op.get_bind(), checkfirst=True)
