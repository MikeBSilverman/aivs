"""Row-level security on the member login: injected SQL reads one firm's content (R32, Q54).

Every member organisation's requests share one database login, and
visibility was a clause each query adds. One SQL injection on the member path
would read every circle's content. The policies here are the second line:
whatever SQL the member login runs, it reaches only rows the acting
organisation may read. ``docs/design-member-content-isolation.md`` is the
design; this module is its application half and the text of its database half.

**The claim.** Each member transaction starts by setting ``aivs.claim`` to a
claim signed for the caller's organisation (:func:`bind_claim`, from the
``after_begin`` event of a request's session). The key is in the database,
where the member login cannot read it; the staff login reads it once per
process through ``aivs_guard.claim_signing_key()``. Injected SQL can set the
setting to anything, but only a value signed with that key verifies, and the
claim names the connection's backend pid and expires minutes later, so one
seen elsewhere is no use. ``aivs_guard.acting_org()`` verifies it, and every
policy compares against it: no claim, no rows.

**The policies** are a coarse bound, deliberately: circle membership inside
its intervals, released, or the firm's own filing. The application's clause
(``policy.visible_content_clause``) still decides what a request shows, with
the ceiling, the pause and the submission state; ``tests/unit/test_row_security.py``
pins the two together on the circle and interval rule.

The functions are written in migrations (``8e1f4c2a7d93``, ``b7d2e9f04c31``) and, for the
suite's schema, from :data:`GUARD_FUNCTIONS`; a migration test holds the two
equal. The policies name roles, which only a deployment knows, so they are
(re)made by the grants step after every upgrade (``db.grants``), from
:func:`member_policy_statements` and :func:`staff_policy_statements`.
"""

from __future__ import annotations

import hashlib
import hmac
import time
import uuid
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import Connection, text
from sqlalchemy.ext.asyncio import AsyncSession

__all__ = [
    "CLAIM_LIFETIME_SECONDS",
    "CLAIM_SETTING",
    "GUARDED_TABLES",
    "GUARD_FUNCTIONS",
    "ClaimSigner",
    "bind_claim",
    "claim_key_row",
    "claim_signer",
    "load_claim_signer",
    "member_policy_statements",
    "staff_policy_statements",
]

#: The transaction-local setting a claim travels in.
CLAIM_SETTING: Final[str] = "aivs.claim"
#: How long a claim verifies for, against the database's clock. Long enough to
#: absorb a modest skew between an app replica's clock and the database's;
#: beyond it every claim fails and the member path reads nothing, the safe way.
CLAIM_LIFETIME_SECONDS: Final[int] = 600
_VERSION: Final[str] = "v1"
#: HMAC-SHA256's block size: the key is padded to it before the pads are made.
_BLOCK: Final[int] = 64

#: The tables the member login reaches only through the policies: the
#: content (phase 1), and the filings and embargoes around it, whose titles,
#: summaries and coordination notes are content too (phase 2).
GUARDED_TABLES: Final[tuple[str, ...]] = (
    "public.stix_objects",
    "public.distributions",
    "public.submissions",
    "public.embargoes",
)


@dataclass(frozen=True)
class ClaimSigner:
    """Signs the claim a member transaction carries. Holds the database's claim key."""

    key: bytes

    def claim(self, org_id: uuid.UUID, backend_pid: int, *, now_epoch: int) -> str:
        """The claim for ``org_id`` on the connection whose backend is ``backend_pid``."""
        payload = f"{_VERSION}|{org_id}|{backend_pid}|{now_epoch + CLAIM_LIFETIME_SECONDS}"
        mac = hmac.new(self.key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{payload}|{mac}"


def claim_key_row(key: bytes) -> dict[str, bytes]:
    """The stored form of a claim key: the key and its HMAC pads.

    Stored with its pads so ``acting_org()`` computes HMAC-SHA256 from the
    built-in ``sha256`` alone: ``sha256(outer || sha256(inner || message))``,
    which is RFC 2104 for a key no longer than the block.
    """
    padded = key.ljust(_BLOCK, b"\x00")
    return {
        "key": key,
        "inner_pad": bytes(byte ^ 0x36 for byte in padded),
        "outer_pad": bytes(byte ^ 0x5C for byte in padded),
    }


_signer: ClaimSigner | None = None


def claim_signer() -> ClaimSigner | None:
    """The process's signer, once :func:`load_claim_signer` has run."""
    return _signer


async def load_claim_signer(staff_session: AsyncSession) -> ClaimSigner:
    """Read the claim key on the staff login, once per process.

    Raises if the database holds none: a member path that cannot sign reads
    nothing, and saying why at the first request is better than an empty page.
    """
    global _signer  # noqa: PLW0603 - one key per process, read once
    if _signer is None:
        key = await staff_session.scalar(text("SELECT aivs_guard.claim_signing_key()"))
        if not key:
            msg = "the database holds no claim key; run the migrations (aivs_guard)"
            raise RuntimeError(msg)
        _signer = ClaimSigner(bytes(key))
    return _signer


def bind_claim(connection: Connection, org_id: uuid.UUID) -> None:
    """Set this transaction's claim for ``org_id``. The first statement of a member transaction.

    Fails closed: with no signer loaded nothing is set, and the policies admit
    nothing.
    """
    signer = _signer
    if signer is None:
        return
    backend_pid = _backend_pid(connection)
    claim = signer.claim(org_id, backend_pid, now_epoch=int(time.time()))
    connection.execute(
        text("SELECT set_config(:setting, :claim, true)"),
        {"setting": CLAIM_SETTING, "claim": claim},
    )


def _backend_pid(connection: Connection) -> int:
    """The server process behind this connection, from the driver: no round trip."""
    driver: Any = connection.connection.driver_connection
    return int(driver.info.backend_pid)


# ---------------------------------------------------------------------------
# The database half
# ---------------------------------------------------------------------------
#: The guard's functions, as migration ``8e1f4c2a7d93`` creates them. Definer
#: functions with a pinned ``search_path``; EXECUTE is revoked from PUBLIC and
#: granted per role by the grants step.
GUARD_FUNCTIONS: Final[tuple[str, ...]] = (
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
$$
""",
    """
CREATE OR REPLACE FUNCTION aivs_guard.claim_signing_key() RETURNS bytea
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT key FROM aivs_guard.claim_key WHERE id = 1
$$
""",
)

#: Who may call which guard function. The member login verifies claims and
#: asks about its own filings; only the staff login reads the key.
MEMBER_FUNCTIONS: Final[tuple[str, ...]] = (
    "aivs_guard.acting_org()",
    "aivs_guard.own_submissions()",
    "aivs_guard.acting_memberships()",
)
STAFF_FUNCTIONS: Final[tuple[str, ...]] = ("aivs_guard.claim_signing_key()",)
_ALL_FUNCTIONS: Final[tuple[str, ...]] = (*MEMBER_FUNCTIONS, *STAFF_FUNCTIONS)

#: Released, and inside one of the acting organisation's membership intervals
#: of the row's circle: the rule of ``policy.visible_content_clause``'s
#: conditions 1 to 3, written once more in SQL; the pin test holds them equal.
#: The intervals arrive once per query, as a map from circle to multirange
#: (``acting_memberships()``), so a row costs an in-memory test. Written as a
#: lookup in ``circle_memberships`` it cost an index scan per row, and search,
#: which reads every visible row, took four times as long.
_DISTRIBUTION_VISIBLE = """(
    distributions.date_added <= now()
    AND distributions.date_added <@ (
        (SELECT aivs_guard.acting_memberships()) ->> distributions.circle_id::text
    )::tstzmultirange
)"""

#: An object is readable where one of its distributions is. The subquery reads
#: ``distributions`` under that table's own policy, so the membership rule is
#: applied there, once, and not repeated here.
_OBJECT_REACHED = """EXISTS (
    SELECT 1 FROM public.distributions reached WHERE reached.stix_object_id = stix_objects.id
)"""

#: The acting organisation's own filings. A set the planner computes once per
#: query and hashes, so a row costs a lookup: a function asked per row would
#: verify the claim once per row. It names only the caller's own filings,
#: which a firm knows already, so it links nobody's together.
_OWN = "submission_id IN (SELECT aivs_guard.own_submissions())"
_OWN_SUBMISSION = "id IN (SELECT aivs_guard.own_submissions())"

#: A filing is readable where one of its distributions is, under the
#: distributions policy as the object subquery above is, or where it is the
#: acting firm's own. One EXISTS over a UNION ALL, not two conditions OR-ed:
#: with the OR, the planner hashed every reachable filing up front, a scan of
#: every distribution, and joined all of a month's rows before sorting, so a
#: TAXII page a month behind took 1.5 s at the load fixture's size. As one
#: correlated EXISTS it probes per row and the page stops at its limit (11 ms).
_SUBMISSION_VISIBLE = """EXISTS (
    SELECT 1 FROM public.distributions reached WHERE reached.submission_id = submissions.id
    UNION ALL
    SELECT 1 WHERE submissions.id IN (SELECT aivs_guard.own_submissions())
)"""
_EMBARGO_REACHED = """EXISTS (
    SELECT 1 FROM public.distributions reached
    WHERE reached.submission_id = embargoes.submission_id
)"""

#: The vendor a coordinated embargo waits for reads that embargo, and not the
#: filing: it is told a release is waiting for it, by id, and says it is ready
#: (SF-111). A sub-select, so the claim is verified once per query.
_NAMED_VENDOR = "vendor_org_id = (SELECT aivs_guard.acting_org())"


def _quoted(role: str) -> str:
    return '"' + role.replace('"', '""') + '"'


def member_policy_statements(role: str) -> list[str]:
    """The member login's policies, replacing any made by an earlier run."""
    member = _quoted(role)
    return [
        # Functions are callable by PUBLIC when made; the migration revokes
        # that, and so does every run of this step, so a function replaced by
        # hand does not reopen the key.
        *(f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC" for function in _ALL_FUNCTIONS),
        "DROP POLICY IF EXISTS aivs_member_read ON public.distributions",
        f"CREATE POLICY aivs_member_read ON public.distributions FOR SELECT TO {member} "
        f"USING ({_DISTRIBUTION_VISIBLE} OR {_OWN})",
        "DROP POLICY IF EXISTS aivs_member_read ON public.stix_objects",
        f"CREATE POLICY aivs_member_read ON public.stix_objects FOR SELECT TO {member} "
        f"USING ({_OBJECT_REACHED} OR {_OWN})",
        "DROP POLICY IF EXISTS aivs_member_insert ON public.stix_objects",
        f"CREATE POLICY aivs_member_insert ON public.stix_objects FOR INSERT TO {member} "
        f"WITH CHECK ({_OWN})",
        "DROP POLICY IF EXISTS aivs_member_read ON public.submissions",
        f"CREATE POLICY aivs_member_read ON public.submissions FOR SELECT TO {member} "
        f"USING ({_SUBMISSION_VISIBLE})",
        # The filer is recorded first (``attribution.record_filing``), so a
        # firm files only as itself: a row it could not read back is refused.
        "DROP POLICY IF EXISTS aivs_member_insert ON public.submissions",
        f"CREATE POLICY aivs_member_insert ON public.submissions FOR INSERT TO {member} "
        f"WITH CHECK ({_OWN_SUBMISSION})",
        "DROP POLICY IF EXISTS aivs_member_read ON public.embargoes",
        f"CREATE POLICY aivs_member_read ON public.embargoes FOR SELECT TO {member} "
        f"USING ({_EMBARGO_REACHED} OR {_OWN} OR {_NAMED_VENDOR})",
        *(f"GRANT EXECUTE ON FUNCTION {function} TO {member}" for function in MEMBER_FUNCTIONS),
        f"GRANT USAGE ON SCHEMA aivs_guard TO {member}",
    ]


def staff_policy_statements(role: str) -> list[str]:
    """The staff login's policies: every row, as before the guard existed."""
    staff = _quoted(role)
    statements = [f"REVOKE ALL ON FUNCTION {function} FROM PUBLIC" for function in _ALL_FUNCTIONS]
    for table in GUARDED_TABLES:
        statements += [
            f"DROP POLICY IF EXISTS aivs_staff_all ON {table}",
            f"CREATE POLICY aivs_staff_all ON {table} TO {staff} USING (true) WITH CHECK (true)",
        ]
    statements += [
        f"GRANT EXECUTE ON FUNCTION {function} TO {staff}" for function in _ALL_FUNCTIONS
    ]
    statements.append(f"GRANT USAGE ON SCHEMA aivs_guard TO {staff}")
    return statements
