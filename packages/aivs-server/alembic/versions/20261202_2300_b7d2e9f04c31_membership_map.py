"""Row-level security reads the acting firm's memberships once per query (R32).

Revision ID: b7d2e9f04c31
Revises: 8e1f4c2a7d93
Created: 2026-12-02 23:00:00+00:00

The distributions policy looked each row's circle up in
``circle_memberships``, an index scan per row. Search reads every row a
member can see (about 171,000 at the load fixture's full size), so with the
policies on it took 4.2 s against a 1 s target, and 0.28 s without them.
``acting_memberships()`` returns the acting organisation's intervals as a
map from circle to multirange, once per query; the policy tests each row's
``date_added`` against it in memory. The policy itself is made by the grants
step (``db.row_security``); this revision adds the function it calls.

The body is written out here, so this revision stays what it was;
``tests/migrations`` holds it equal to ``row_security.GUARD_FUNCTIONS``.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "b7d2e9f04c31"
down_revision: str | None = "8e1f4c2a7d93"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_FUNCTION = """
CREATE OR REPLACE FUNCTION aivs_guard.acting_memberships() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT coalesce(jsonb_object_agg(held.circle_id::text, held.intervals::text), '{}'::jsonb)
    FROM (
        SELECT membership.circle_id,
               range_agg(tstzrange(membership.joined_at, membership.left_at, '[)')) AS intervals
        FROM public.circle_memberships membership
        WHERE membership.org_id = aivs_guard.acting_org()
        GROUP BY membership.circle_id
    ) held
$$"""


def upgrade() -> None:
    op.execute(_FUNCTION)
    op.execute("REVOKE ALL ON FUNCTION aivs_guard.acting_memberships() FROM PUBLIC")


def downgrade() -> None:
    # CASCADE: the member policy the grants step made calls it, and the
    # previous revision's grants step makes the policy again without it.
    op.execute("DROP FUNCTION IF EXISTS aivs_guard.acting_memberships() CASCADE")
