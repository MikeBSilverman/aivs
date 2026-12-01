"""Retrieval receipts are append-only, like every other table of evidence.

``acknowledgments`` is the record a member's regulator is shown: who
retrieved, acknowledged or acted on a warning, and when (data-inventory.md,
class ``evidence``). Every other evidence table carries the
``aivs_deny_mutation`` triggers; this one did not, and the staff login held
UPDATE and DELETE on it (grants.py gives DML on every table that carries no
trigger). So the application role, or SQL injected on the staff path, could
rewrite "member X retrieved the warning at T" after the fact (T1's T17
audit, 2026-12-01).

Nothing in the application updates or deletes a receipt: they are written
by an insert that does nothing on conflict, and offboarding keeps evidence.
So the triggers cost nothing. Once they exist, the grants step strips UPDATE,
DELETE and TRUNCATE from the application role on its next run, because it
reads append-only-ness from the triggers.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "24fbdc0f19a9"
down_revision: str | None = "9c2e2f74cf50"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    for operation in ("update", "delete", "truncate"):
        op.execute(
            f'CREATE TRIGGER "acknowledgments_deny_{operation}" '
            f"BEFORE {operation.upper()} ON acknowledgments "
            "FOR EACH STATEMENT EXECUTE FUNCTION aivs_deny_mutation();"
        )
    op.execute("REVOKE UPDATE, DELETE, TRUNCATE ON acknowledgments FROM PUBLIC;")


def downgrade() -> None:
    for operation in ("update", "delete", "truncate"):
        op.execute(f'DROP TRIGGER IF EXISTS "acknowledgments_deny_{operation}" ON acknowledgments;')
