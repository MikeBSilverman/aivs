"""A coordinated embargo names its vendor and has a backstop date (Q53, R47).

Revision ID: 5d8c2b7e1f94
Revises: 7b3e9f21c4d8
Created: 2026-12-02 18:00:00+00:00

``coordinated`` was accepted and stored as advisory: nothing happened when
the vendor was ready, so a submitter who chose it got a timer or a manual
hold whatever the vendor did. Now an editor names the vendor when
distributing, and that vendor, and nobody else, can record that it is ready
to publish. The record alerts the editors; an editor releases through early
release, which re-checks the content rules. The vendor never releases
anything itself, because only an ISAC editor distributes.

Every coordinated embargo has a release time, the backstop: if neither the
vendor nor an editor acts, the clock releases it like a timer. That is why
the timer's check widens to cover it rather than a new one beside it. The
default backstop is the instance's, 30 days unless a system admin changes it.

``vendor_org_id`` is RESTRICT, like every reference that is evidence of who
could do what.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "5d8c2b7e1f94"
down_revision: str | None = "7b3e9f21c4d8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("embargoes", sa.Column("vendor_org_id", sa.Uuid(), nullable=True))
    op.add_column(
        "embargoes", sa.Column("vendor_ready_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_foreign_key(
        op.f("fk_embargoes_vendor_org_id_organizations"),
        "embargoes",
        "organizations",
        ["vendor_org_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_index(op.f("ix_embargoes_vendor_org_id"), "embargoes", ["vendor_org_id"])
    op.drop_constraint(op.f("ck_embargoes_timer_requires_release_at"), "embargoes", type_="check")
    op.create_check_constraint(
        op.f("ck_embargoes_timer_requires_release_at"),
        "embargoes",
        "(policy NOT IN ('timer', 'coordinated')) OR (release_at IS NOT NULL)",
    )
    op.create_check_constraint(
        op.f("ck_embargoes_coordinated_names_a_vendor"),
        "embargoes",
        "(policy <> 'coordinated') OR (vendor_org_id IS NOT NULL)",
    )
    op.create_check_constraint(
        op.f("ck_embargoes_vendor_ready_needs_a_vendor"),
        "embargoes",
        "(vendor_ready_at IS NULL) OR (vendor_org_id IS NOT NULL)",
    )
    op.add_column(
        "instance_controls",
        sa.Column(
            "coordinated_backstop_days", sa.Integer(), server_default=sa.text("30"), nullable=False
        ),
    )
    op.create_check_constraint(
        op.f("ck_instance_controls_coordinated_backstop_in_range"),
        "instance_controls",
        "coordinated_backstop_days BETWEEN 1 AND 365",
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f("ck_instance_controls_coordinated_backstop_in_range"),
        "instance_controls",
        type_="check",
    )
    op.drop_column("instance_controls", "coordinated_backstop_days")
    op.drop_constraint(
        op.f("ck_embargoes_vendor_ready_needs_a_vendor"), "embargoes", type_="check"
    )
    op.drop_constraint(
        op.f("ck_embargoes_coordinated_names_a_vendor"), "embargoes", type_="check"
    )
    op.drop_constraint(op.f("ck_embargoes_timer_requires_release_at"), "embargoes", type_="check")
    op.create_check_constraint(
        op.f("ck_embargoes_timer_requires_release_at"),
        "embargoes",
        "(policy <> 'timer') OR (release_at IS NOT NULL)",
    )
    op.drop_index(op.f("ix_embargoes_vendor_org_id"), table_name="embargoes")
    op.drop_constraint(
        op.f("fk_embargoes_vendor_org_id_organizations"), "embargoes", type_="foreignkey"
    )
    op.drop_column("embargoes", "vendor_ready_at")
    op.drop_column("embargoes", "vendor_org_id")
