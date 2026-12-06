"""Row-level security on filings and embargoes, phase 2 (R32, Q54).

Revision ID: c4a9e3d7b2f8
Revises: b7d2e9f04c31
Created: 2026-12-05 10:00:00+00:00

Phase 1 confined the member login's reads of content (``stix_objects``,
``distributions``) to the acting firm's. A submission's title and summary,
and an embargo's coordination notes, are content too, and SQL on the member
path still read every firm's: drafts, embargoed filings, other circles'. This
revision switches row-level security on for ``submissions`` and
``embargoes``; the grants step makes their policies (``db.row_security``), as
it does for the first two.

A member may insert a submission, and read its defaults back, only as one of
its own filings, which the database learns from ``attribution.submitters``.
So the filer is now recorded before the submission row, and the foreign key
from the filer to its submission is checked at commit instead of at once.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "c4a9e3d7b2f8"
down_revision: str | None = "b7d2e9f04c31"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_GUARDED = ("public.submissions", "public.embargoes")
_POLICIES = (
    ("aivs_member_read", "public.submissions"),
    ("aivs_member_insert", "public.submissions"),
    ("aivs_member_read", "public.embargoes"),
    ("aivs_staff_all", "public.submissions"),
    ("aivs_staff_all", "public.embargoes"),
)
_FILER_KEY = "fk_submitters_submission_id"


def _filer_key(*, deferred: bool) -> None:
    op.drop_constraint(_FILER_KEY, "submitters", schema="attribution", type_="foreignkey")
    op.create_foreign_key(
        _FILER_KEY,
        "submitters",
        "submissions",
        ["submission_id"],
        ["id"],
        source_schema="attribution",
        referent_schema="public",
        ondelete="RESTRICT",
        deferrable=deferred or None,
        initially="DEFERRED" if deferred else None,
    )


def upgrade() -> None:
    _filer_key(deferred=True)
    for table in _GUARDED:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    for name, table in _POLICIES:
        op.execute(f"DROP POLICY IF EXISTS {name} ON {table}")
    for table in _GUARDED:
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    _filer_key(deferred=False)
