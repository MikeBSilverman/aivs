"""One Salesforce Account is one organisation's, whatever case it was typed in (T22, B-C3).

Revision ID: c41d8e2a6f30
Revises: a3c9e1f07b52
Created: 2026-12-02 09:00:00+00:00

5e0a7c2d9b14 made ``organizations.salesforce_account_id`` unique as stored,
but an 18-character Salesforce id is case-insensitive and the sync compares it
so. Two organisations could hold one Account typed in different case, and the
sync then filed its domains under whichever row it met last. The unique
constraint is replaced by a unique index on the upper-cased id; the value is
kept as typed, since that is what the SOQL query carries.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "c41d8e2a6f30"
down_revision: str | None = "a3c9e1f07b52"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint(
        op.f("uq_organizations_salesforce_account_id"), "organizations", type_="unique"
    )
    op.create_index(
        "uq_organizations_salesforce_account",
        "organizations",
        [sa.text("upper(salesforce_account_id)")],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("uq_organizations_salesforce_account", table_name="organizations")
    op.create_unique_constraint(
        op.f("uq_organizations_salesforce_account_id"), "organizations", ["salesforce_account_id"]
    )
