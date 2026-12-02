"""Record which deactivations the member directory made (Q46, SCIM).

Revision ID: a3c9e1f07b52
Revises: 5e0a7c2d9b14
Created: 2026-12-01 21:00:00+00:00

The SCIM endpoint lets the ISAC's member directory turn a federated person
off. It may turn back on only someone it turned off: a person deactivated in
AIVS for any other reason stays off whatever the directory says, or the
directory could undo a decision it never made. ``directory_deactivated_at`` is
how the server tells the two apart. Null while active, and for every other
kind of deactivation.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "a3c9e1f07b52"
down_revision: str | None = "5e0a7c2d9b14"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "operators",
        sa.Column("directory_deactivated_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_operators_directory_deactivation_is_off"),
        "operators",
        "directory_deactivated_at IS NULL OR (NOT is_active AND federated_issuer IS NOT NULL)",
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f("ck_operators_directory_deactivation_is_off"), "operators", type_="check"
    )
    op.drop_column("operators", "directory_deactivated_at")
