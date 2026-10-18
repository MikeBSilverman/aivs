"""A draft's version, compared on every amendment (Phase I, slice I4; SF-102).

Revision ID: 75d26d54fc8b
Revises: 37c8bd044fe0
Created: 2026-10-17 18:00:00+00:00

Two people at one firm amending one draft each read it, change it and save.
The PATCH held a row lock, so the two saves never interleaved, but the second
still replaced the first wholesale: a colleague's new bundle silently undone
by a title fix made from an older read. The lock orders writes; it cannot say
whether the writer saw the write before it. ``version`` is what the caller
read, sent back with the amendment, and a mismatch is a 409.

Existing rows start at 1, which is what a client reading them now is shown.
The member login is granted no UPDATE on ``submissions``, and that holds: an
amendment is written staff side (``member_staff_writes``).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "75d26d54fc8b"
down_revision: str | None = "37c8bd044fe0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "submissions",
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("submissions", "version")
