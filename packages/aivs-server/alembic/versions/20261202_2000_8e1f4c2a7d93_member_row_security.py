"""Row-level security on the member login: SQL there reads one firm's content (R32, Q54).

Revision ID: 8e1f4c2a7d93
Revises: 5d8c2b7e1f94
Created: 2026-12-02 20:00:00+00:00

Every member organisation's requests share one database login, and
visibility was a clause each query adds, so one SQL injection on the member
path read every circle's content: embargoed, RED, other firms' drafts (threat
model R32). Mike chose row-level security on a claim the application signs
per transaction (Q54); ``docs/design-member-content-isolation.md`` is the
design and ``aivs_server.db.row_security`` the application half.

This revision makes the guard: the ``aivs_guard`` schema, the claim key (32
random bytes from this process, stored with its HMAC pads so the database
needs only the built-in ``sha256``), the functions that verify a claim and
list the acting firm's own filings, and row-level security switched on for
the two content tables. EXECUTE on the functions is revoked from PUBLIC:
functions are callable by everyone by default, and ``claim_signing_key()``
returns the key.

It makes no policy. Policies name roles, which only a deployment knows, so
the grants step makes them after every upgrade (``db.grants``), as it makes
the grants. Until it runs the staff and member logins read nothing from the
two tables, which fails closed; it runs in the same transaction as this
revision.

The function bodies are written out here rather than imported, so this
revision stays what it was; ``tests/migrations`` holds them equal to
``row_security.GUARD_FUNCTIONS``.
"""

from __future__ import annotations

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "8e1f4c2a7d93"
down_revision: str | None = "5d8c2b7e1f94"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_GUARDED = ("public.stix_objects", "public.distributions")
_SIGNATURES = (
    "aivs_guard.acting_org()",
    "aivs_guard.own_submissions()",
    "aivs_guard.claim_signing_key()",
)
_POLICIES = (
    ("aivs_member_read", "public.distributions"),
    ("aivs_member_read", "public.stix_objects"),
    ("aivs_member_insert", "public.stix_objects"),
    ("aivs_staff_all", "public.distributions"),
    ("aivs_staff_all", "public.stix_objects"),
)

_FUNCTIONS: tuple[str, ...] = (
    """
CREATE OR REPLACE FUNCTION aivs_guard.acting_org() RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    claim text := current_setting('aivs.claim', true);
    parts text[];
    signed text;
    stored aivs_guard.claim_key%ROWTYPE;
BEGIN
    IF claim IS NULL OR claim = '' THEN
        RETURN NULL;
    END IF;
    parts := string_to_array(claim, '|');
    IF array_length(parts, 1) <> 5 OR parts[1] <> 'v1' THEN
        RETURN NULL;
    END IF;
    SELECT * INTO stored FROM aivs_guard.claim_key WHERE id = 1;
    signed := array_to_string(parts[1:4], '|');
    IF encode(sha256(stored.outer_pad || sha256(stored.inner_pad || convert_to(signed, 'UTF8'))),
              'hex') <> parts[5] THEN
        RETURN NULL;
    END IF;
    IF parts[3]::integer <> pg_backend_pid() THEN
        RETURN NULL;
    END IF;
    IF parts[4]::bigint <= extract(epoch FROM now()) THEN
        RETURN NULL;
    END IF;
    RETURN parts[2]::uuid;
EXCEPTION WHEN others THEN
    RETURN NULL;
END;
$$
""",
    """
CREATE OR REPLACE FUNCTION aivs_guard.own_submissions() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT filer.submission_id FROM attribution.submitters filer
    WHERE filer.org_id = aivs_guard.acting_org()
$$
""",
    """
CREATE OR REPLACE FUNCTION aivs_guard.claim_signing_key() RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT key FROM aivs_guard.claim_key WHERE id = 1
$$
""",
)


def _key_row() -> dict[str, bytes]:
    key = os.urandom(32)
    padded = key.ljust(64, b"\x00")
    return {
        "key": key,
        "inner_pad": bytes(byte ^ 0x36 for byte in padded),
        "outer_pad": bytes(byte ^ 0x5C for byte in padded),
    }


def upgrade() -> None:
    op.execute("CREATE SCHEMA IF NOT EXISTS aivs_guard")
    op.create_table(
        "claim_key",
        sa.Column("id", sa.SmallInteger(), nullable=False),
        sa.Column("key", sa.LargeBinary(), nullable=False),
        sa.Column("inner_pad", sa.LargeBinary(), nullable=False),
        sa.Column("outer_pad", sa.LargeBinary(), nullable=False),
        sa.CheckConstraint("id = 1", name=op.f("ck_claim_key_single_row")),
        sa.CheckConstraint("length(key) = 32", name=op.f("ck_claim_key_key_is_32_bytes")),
        sa.CheckConstraint(
            "length(inner_pad) = 64 AND length(outer_pad) = 64",
            name=op.f("ck_claim_key_pads_are_one_block"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_claim_key")),
        schema="aivs_guard",
    )
    op.get_bind().execute(
        sa.text(
            "INSERT INTO aivs_guard.claim_key (id, key, inner_pad, outer_pad) "
            "VALUES (1, :key, :inner_pad, :outer_pad)"
        ),
        _key_row(),
    )
    for function in _FUNCTIONS:
        op.execute(function)
    for signature in _SIGNATURES:
        op.execute(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC")
    for table in _GUARDED:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    for name, table in _POLICIES:
        op.execute(f"DROP POLICY IF EXISTS {name} ON {table}")
    for table in _GUARDED:
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    for signature in reversed(_SIGNATURES):
        op.execute(f"DROP FUNCTION IF EXISTS {signature}")
    op.drop_table("claim_key", schema="aivs_guard")
    op.execute("DROP SCHEMA aivs_guard")
