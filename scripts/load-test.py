"""Seed three years of an ISAC's volume, and time what members wait on (NFR-P1 to P4).

    python scripts/load-test.py seed  --database-url URL [--years 3] [--scale 1.0]
    python scripts/load-test.py bench --database-url URL

``seed`` expects a database already migrated to head (``alembic upgrade head``),
so its indexes are the ones a deployment has. It writes NFR-P1's volume: 250
organisations, and per year 5,000 vulnerabilities in 50,000 STIX objects,
distributed into an all-members circle and one of seven sector circles. Rows
are built with the writers' own helpers (the owner tag and owner tokens under a
fresh attribution key, ingest's index columns), so the reads measured are the
reads a real instance does. ``--scale`` shrinks it for a quick run.

``bench`` times the service functions the routes call -- a TAXII page, a
distribution to the 250-member circle, a search -- and prints p50, p95 and p99.
It measures the database work, which dominates, not HTTP or TLS: a request
through nginx costs those on top.

Refuses the test database, which its suite truncates.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import os
import statistics
import time
import uuid
from collections.abc import Awaitable, Callable, Sequence
from typing import Any, Final

from sqlalchemy import insert, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from aivs_schemas.enums import (
    TLP,
    CircleRole,
    DiscoveryScope,
    OperatorRole,
    OrgStatus,
    OrgType,
    SubmissionState,
)
from aivs_schemas.extension.builders import AIVS_INTEL_EXTENSION_ID
from aivs_server.auth.attribution_key import KEY_BYTES, AttributionKey
from aivs_server.auth.context import AuthContext, AuthMethod
from aivs_server.auth.memberships import load_circle_grants
from aivs_server.auth.policy import tlp_ceiling_clause
from aivs_server.db.models import (
    Circle,
    CircleMembership,
    Distribution,
    Organization,
    StixObject,
    Submission,
    TaxiiCollection,
)
from aivs_server.db.row_security import bind_claim, load_claim_signer
from aivs_server.services.attribution import FilingRecord, owner_tokens_for, record_filing
from aivs_server.services.distribution import distribute_submission
from aivs_server.services.indexing import intel_index_fields
from aivs_server.services.search import SearchTerms, search_visible
from aivs_server.taxii.filters import TaxiiFilters
from aivs_server.taxii.queries import build_object_listing_query
from aivs_server.taxii.resources import truncate_to_taxii_precision

ORGANISATIONS: Final[int] = 250
VULNERABILITIES_PER_YEAR: Final[int] = 5_000
#: One vulnerability, two courses of action, three indicators, four links:
#: 50,000 objects a year at 5,000 vulnerabilities.
OBJECTS_PER_SUBMISSION: Final[int] = 10
SECTOR_CIRCLES: Final[int] = 7
BATCH: Final[int] = 500
PAGE: Final[int] = 100
ALL_MEMBERS: Final[str] = "load-all-members"


# ---------------------------------------------------------------------------
# Objects
# ---------------------------------------------------------------------------
def _stamp(moment: dt.datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _sdo(stix_type: str, moment: dt.datetime, **properties: Any) -> dict[str, Any]:
    return {
        "type": stix_type,
        "spec_version": "2.1",
        "id": f"{stix_type}--{uuid.uuid4()}",
        "created": _stamp(moment),
        "modified": _stamp(moment),
        **properties,
    }


def _intel(**body: Any) -> dict[str, Any]:
    return {
        AIVS_INTEL_EXTENSION_ID: {
            "extension_type": "property-extension",
            "aivs_schema_version": "2.0",
            **body,
        }
    }


def advisory(number: int, moment: dt.datetime) -> list[dict[str, Any]]:
    """One vulnerability and what makes its page useful, as a member would file it."""
    vulnerability = _sdo(
        "vulnerability",
        moment,
        name=f"Gateway flaw {number}",
        description="Authentication bypass in the management interface.",
        extensions=_intel(
            discovery_scope="own_product",
            cve_status="pre-cve",
            affected_products=[{"vendor": f"Vendor {number % 400}", "product": "Gateway"}],
            nvd_published=(moment + dt.timedelta(days=14)).date().isoformat(),
        ),
    )
    fixes = [
        _sdo("course-of-action", moment, name=f"{kind} {number}", extensions=_intel(category=kind))
        for kind in ("vendor_fix", "mitigation")
    ]
    indicators = [
        _sdo(
            "indicator",
            moment,
            name=f"Probe {number}.{n}",
            pattern_type="stix",
            pattern=f"[ipv4-addr:value = '10.{n}.{number % 250}.{number % 200}']",
            valid_from=_stamp(moment),
            valid_until=_stamp(moment + dt.timedelta(days=90)),
        )
        for n in range(3)
    ]
    links = [
        _sdo(
            "relationship",
            moment,
            relationship_type=kind,
            source_ref=other["id"],
            target_ref=vulnerability["id"],
        )
        for other, kind in (
            (fixes[0], "remediates"),
            (fixes[1], "mitigates"),
            (indicators[0], "indicates"),
            (indicators[1], "indicates"),
        )
    ]
    return [vulnerability, *fixes, *indicators, *links]


# ---------------------------------------------------------------------------
# Seeding
# ---------------------------------------------------------------------------
async def _community(session: AsyncSession, joined: dt.datetime) -> list[Circle]:
    """250 members, an all-members circle and seven sector circles, joined at ``joined``."""
    members = [
        Organization(
            slug=f"load-member-{n:03d}",
            name=f"Load member {n:03d}",
            org_type=OrgType.GSIB if n % 5 == 0 else OrgType.SECTION9,
            status=OrgStatus.ACTIVE,
            stix_identity_id=f"identity--{uuid.uuid4()}",
        )
        for n in range(ORGANISATIONS)
    ]
    circles = [Circle(slug=ALL_MEMBERS, name="All members", minimum_tlp=TLP.AMBER)]
    circles += [
        Circle(slug=f"load-sector-{n}", name=f"Sector {n}", minimum_tlp=TLP.AMBER)
        for n in range(SECTOR_CIRCLES)
    ]
    isac = Organization(
        slug="load-isac",
        name="Load ISAC",
        org_type=OrgType.ADMIN,
        status=OrgStatus.ACTIVE,
        stix_identity_id=f"identity--{uuid.uuid4()}",
    )
    session.add_all([isac, *members, *circles])
    await session.flush()
    for n, member in enumerate(members):
        for circle in (circles[0], circles[1 + n % SECTOR_CIRCLES]):
            session.add(
                CircleMembership(
                    circle_id=circle.id,
                    org_id=member.id,
                    role=CircleRole.CONTRIBUTOR,
                    joined_at=joined,
                )
            )
    session.add_all(TaxiiCollection(circle_id=c.id, title=c.name, alias=c.slug) for c in circles)
    await session.commit()
    return circles


async def _file(
    session: AsyncSession,
    key: AttributionKey,
    filer: Organization,
    moment: dt.datetime,
    number: int,
    *,
    state: SubmissionState,
) -> tuple[Submission, list[dict[str, Any]]]:
    """File one advisory through the attribution module's own writer; its objects' rows.

    ``record_filing`` tags the submission and records its filer: the script never
    writes who filed what itself (``test_attribution_boundary``).
    """
    submission = Submission(
        state=state,
        tlp=TLP.AMBER,
        discovery_scope=DiscoveryScope.OWN_PRODUCT,
        title=f"Advisory {number}",
        distributed_at=moment if state is SubmissionState.DISTRIBUTED else None,
    )
    filing = FilingRecord(org_id=filer.id, created_by=None, proxy_editor=None, proxy_consent=None)
    await record_filing(session, key, submission, filing)
    objects = advisory(number, moment)
    tokens = owner_tokens_for(key, filer.id, (obj["id"] for obj in objects), owner_is_isac=False)
    rows = [
        {
            "id": uuid.uuid4(),
            "stix_id": obj["id"],
            "type": obj["type"],
            "spec_version": "2.1",
            "created": moment,
            "modified": moment,
            "submission_id": submission.id,
            "raw": obj,
            "owner_token": tokens[obj["id"]],
            "name": obj.get("name"),
            **intel_index_fields(obj),
        }
        for obj in objects
    ]
    return submission, rows


async def seed(database_url: str, *, years: int, scale: float) -> None:
    engine = create_async_engine(database_url)
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    key = AttributionKey(os.urandom(KEY_BYTES))
    now = dt.datetime.now(dt.UTC)
    start = now - dt.timedelta(days=365 * years)
    total = int(VULNERABILITIES_PER_YEAR * years * scale)
    async with factory() as session:
        circles = await _community(session, joined=start - dt.timedelta(days=1))
        members = list(
            (
                await session.scalars(
                    select(Organization).where(Organization.slug.like("load-member-%"))
                )
            ).all()
        )
        for first in range(0, total, BATCH):
            await _seed_batch(
                session,
                key=key,
                members=members,
                circles=circles,
                start=start,
                now=now,
                numbers=range(first, min(first + BATCH, total)),
            )
            print(f"  {min(first + BATCH, total)}/{total} advisories")  # noqa: T201 - progress
        # A bulk load leaves the planner without statistics, and every page
        # then takes the slow plan until autovacuum catches up (1% scale: about
        # a second a page before, 3 ms after).
        # Statistics are written transactionally: uncommitted, they are lost.
        await session.execute(text("ANALYZE"))
        await session.commit()
    await engine.dispose()


async def _seed_batch(
    session: AsyncSession,
    *,
    key: AttributionKey,
    members: Sequence[Organization],
    circles: Sequence[Circle],
    start: dt.datetime,
    now: dt.datetime,
    numbers: range,
) -> None:
    span = (now - start).total_seconds()
    objects: list[dict[str, Any]] = []
    distributions: list[dict[str, Any]] = []
    for number in numbers:
        moment = truncate_to_taxii_precision(
            start + dt.timedelta(seconds=span * number / max(numbers.stop, 1))
        )
        submission, rows = await _file(
            session,
            key,
            members[number % len(members)],
            moment,
            number,
            state=SubmissionState.DISTRIBUTED,
        )
        objects.extend(rows)
        for circle in (circles[0], circles[1 + number % SECTOR_CIRCLES]):
            distributions.extend(
                {
                    "stix_object_id": row["id"],
                    "circle_id": circle.id,
                    "submission_id": submission.id,
                    "date_added": moment,
                }
                for row in rows
            )
    await session.execute(insert(StixObject), objects)
    await session.execute(insert(Distribution), distributions)
    await session.commit()


# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------
async def _timed(runs: int, call: Callable[[], Awaitable[Any]]) -> list[float]:
    timings = []
    for _ in range(runs):
        began = time.perf_counter()
        await call()
        timings.append((time.perf_counter() - began) * 1000)
    return timings


def _report(name: str, timings: Sequence[float], target: str) -> None:
    ordered = sorted(timings)
    p95 = ordered[max(0, round(0.95 * len(ordered)) - 1)]
    p99 = ordered[max(0, round(0.99 * len(ordered)) - 1)]
    print(  # noqa: T201 - the benchmark's output
        f"{name:42} n={len(ordered):3}  p50={statistics.median(ordered):7.1f} ms  "
        f"p95={p95:7.1f} ms  p99={p99:7.1f} ms   target {target}"
    )


async def _member_context(session: AsyncSession) -> tuple[AuthContext, uuid.UUID]:
    member = await session.scalar(
        select(Organization).where(Organization.slug == "load-member-001")
    )
    circle_id = await session.scalar(select(Circle.id).where(Circle.slug == ALL_MEMBERS))
    if member is None or circle_id is None:
        msg = "seed the database first"
        raise SystemExit(msg)
    ctx = AuthContext(
        org_id=member.id,
        org_slug=member.slug,
        org_type=member.org_type,
        org_status=member.status,
        auth_method=AuthMethod.MTLS,
        circles=await load_circle_grants(session, member.id),
    )
    return ctx, circle_id


#: The application's planning rule (db.engine): without it the bench would
#: time the generic plan a prepared statement falls back to.
_PLANNING = {"options": "-c plan_cache_mode=force_custom_plan"}


async def bench(database_url: str, member_database_url: str | None) -> None:
    """Time a member's reads and an editor's distribution.

    With ``member_database_url`` the reads run as the application runs them: on
    the member login, under row-level security, with a signed claim (R32).
    Without it they run on ``database_url``, whose superuser bypasses the
    policies, so the figures leave out what the policies cost.
    """
    engine = create_async_engine(database_url, pool_size=4, connect_args=_PLANNING)
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with factory() as staff:
        ctx, circle_id = await _member_context(staff)
        await load_claim_signer(staff)
    member_engine = (
        create_async_engine(member_database_url, pool_size=4, connect_args=_PLANNING)
        if member_database_url
        else engine
    )
    async with async_sessionmaker(bind=member_engine, expire_on_commit=False)() as session:
        if member_database_url:
            connection = await session.connection()
            await connection.run_sync(bind_claim, ctx.org_id)
        where = "the member login, under row-level security" if member_database_url else "staff"
        print(f"reads on {where}")  # noqa: T201 - a CLI report, like _report's lines
        await _reads(session, ctx, circle_id)
    async with factory() as session:
        _report(
            "Distribute 10 objects to 250 members", await _distributions(session), "< 2 s (NFR-P3)"
        )
    if member_engine is not engine:
        await member_engine.dispose()
    await engine.dispose()


async def _reads(session: AsyncSession, ctx: AuthContext, circle_id: uuid.UUID) -> None:
    """A member's TAXII pages and search, each run enough times to see a prepared plan."""
    now = dt.datetime.now(dt.UTC)
    intervals = ctx.circles[circle_id].intervals

    def page(added_after: dt.datetime | None) -> Callable[[], Awaitable[Any]]:
        query = build_object_listing_query(
            circle_id=circle_id,
            intervals=intervals,
            ceiling=tlp_ceiling_clause(ctx),
            filters=TaxiiFilters(added_after=added_after),
            now=now,
            cursor=None,
            limit=PAGE,
        )
        return lambda: session.execute(query)

    _report(
        "TAXII page, first poll (oldest 100)",
        await _timed(50, page(None)),
        "p99 < 500 ms (NFR-P2)",
    )
    _report(
        "TAXII page, 5-minute poll",
        await _timed(200, page(now - dt.timedelta(minutes=5))),
        "p99 < 500 ms (NFR-P2)",
    )
    _report(
        "TAXII page, a month behind",
        await _timed(50, page(now - dt.timedelta(days=30))),
        "p99 < 500 ms (NFR-P2)",
    )
    search = await _timed(
        30, lambda: search_visible(session, ctx, SearchTerms("gateway"), now=now, limit=50)
    )
    _report("Search 'gateway'", search, "p95 < 1 s (NFR-P4)")


async def _distributions(session: AsyncSession) -> list[float]:
    """Distribute ten fresh submissions to the all-members circle, committing each."""
    isac = await session.scalar(select(Organization).where(Organization.org_type == OrgType.ADMIN))
    if isac is None:
        msg = "the instance needs its ISAC organisation (bootstrap it first)"
        raise SystemExit(msg)
    editor = AuthContext(
        org_id=isac.id,
        org_slug=isac.slug,
        org_type=OrgType.ADMIN,
        org_status=OrgStatus.ACTIVE,
        auth_method=AuthMethod.PORTAL_SESSION,
        operator_id=uuid.uuid4(),
        operator_roles=frozenset({OperatorRole.ISAC_EDITOR}),
    )
    key = AttributionKey(os.urandom(KEY_BYTES))
    circle_id = await session.scalar(select(Circle.id).where(Circle.slug == ALL_MEMBERS))
    filer = await session.scalar(select(Organization).where(Organization.slug == "load-member-002"))
    if circle_id is None or filer is None:
        msg = "seed the database first"
        raise SystemExit(msg)
    timings = []
    for number in range(10):
        moment = dt.datetime.now(dt.UTC)
        submission, rows = await _file(
            session, key, filer, moment, 10_000_000 + number, state=SubmissionState.VALIDATED
        )
        await session.execute(insert(StixObject), rows)
        await session.commit()
        loaded = await session.get(Submission, submission.id, with_for_update=True)
        if loaded is None:
            msg = "the submission just written is gone"
            raise SystemExit(msg)
        began = time.perf_counter()
        await distribute_submission(
            session, editor, loaded, key=key, circle_ids=[circle_id], vendor_org_id=None
        )
        await session.commit()
        timings.append((time.perf_counter() - began) * 1000)
    return timings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("seed", "bench"))
    parser.add_argument("--database-url", required=True)
    parser.add_argument(
        "--member-database-url",
        help="bench the reads on this member login, under row-level security",
    )
    parser.add_argument("--years", type=int, default=3)
    parser.add_argument("--scale", type=float, default=1.0)
    args = parser.parse_args()
    if "aivs_test" in args.database_url:
        parser.error("refusing the test database: its suite truncates it")
    if args.command == "seed":
        asyncio.run(seed(args.database_url, years=args.years, scale=args.scale))
    else:
        asyncio.run(bench(args.database_url, args.member_database_url))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
