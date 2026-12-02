"""Read-only queries behind ``scenario.sh``.

Deliberately routed through the application's own visibility logic
(``auth.policy.visible_content_clause``) rather than through queries written for
the demo. A demonstration that reimplements the rule it is demonstrating proves
nothing about the system; this one shows exactly what a member's TAXII poll
would return, because it asks the same question the server asks.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import os
import sys
import uuid
from collections.abc import Mapping
from typing import Any

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from aivs_schemas.enums import AckType, AckVia, CircleRole, OrgType
from aivs_server.auth.memberships import load_circle_grants
from aivs_server.auth.policy import Intervals, visible_content_clause
from aivs_server.db.models import (
    Acknowledgment,
    Circle,
    CircleMembership,
    Distribution,
    Organization,
    StixObject,
    Submission,
)
from aivs_server.services.attribution import submitter_of
from aivs_server.services.lead_time import item_lead
from aivs_server.services.readiness import Availability, has_something_to_do, readiness_in
from aivs_server.services.receipts import record_retrievals

DATABASE_URL = os.environ.get(
    "AIVS_DEMO_DATABASE_URL",
    "postgresql+psycopg://aivs@127.0.0.1:55432/aivs_demo",
)


def out(line: str = "") -> None:
    print(line)  # noqa: T201 - this script's entire purpose is printing


async def community(session: AsyncSession) -> None:
    rows = (
        await session.execute(
            select(Organization.name, Organization.org_type, Circle.name, CircleMembership.role)
            .join(CircleMembership, CircleMembership.org_id == Organization.id, isouter=True)
            .join(Circle, Circle.id == CircleMembership.circle_id, isouter=True)
            .order_by(Organization.name, Circle.name)
        )
    ).all()

    current = None
    for org_name, org_type, circle_name, role in rows:
        if org_name != current:
            out(f"  {org_name}  ({str(org_type).replace('_', ' ')})")
            current = org_name
        if circle_name:
            label = "contributes to" if role is CircleRole.CONTRIBUTOR else "reads"
            out(f"      {label:>14}  {circle_name}")
    out()
    out("  Ridgeline Utilities is deliberately outside the two tighter circles.")


async def submission(session: AsyncSession) -> None:
    record = (await session.execute(select(Submission))).scalars().first()
    if record is None:
        out("  (nothing seeded)")
        return

    submitter = await session.get(Organization, await submitter_of(session, record))
    objects = (
        (await session.execute(select(StixObject).where(StixObject.submission_id == record.id)))
        .scalars()
        .all()
    )

    out(f"  {record.title}")
    out(f"  filed by {submitter.name if submitter else '?'}")
    out(f"  marking  {str(record.tlp).replace('_', '+').upper()}")
    out(f"  scope    {str(record.discovery_scope).replace('_', ' ')}")
    out()
    for item in sorted(objects, key=lambda o: (o.type, o.name or "")):
        if item.type == "vulnerability":
            out(f"      vulnerability   {item.name}")
    chain = sum(1 for item in objects if item.type == "relationship")
    out(f"      {chain} 'chains-to' relationships joining them in exploit order")


async def _visible_counts(session: AsyncSession, now: dt.datetime) -> list[tuple[str, int]]:
    """How many objects each organisation can see right now."""
    results: list[tuple[str, int]] = []
    orgs = (await session.execute(select(Organization).order_by(Organization.name))).scalars().all()
    for org in orgs:
        grants = await _grants(session, org)
        count = (
            await session.scalar(
                select(func.count(func.distinct(Distribution.stix_object_id)))
                .select_from(Distribution)
                .join(Submission, Submission.id == Distribution.submission_id)
                .where(visible_content_clause(grants, now))
            )
        ) or 0
        results.append((org.name, count))
    return results


async def visibility(session: AsyncSession) -> None:
    now = dt.datetime.now(dt.UTC)
    for name, count in await _visible_counts(session, now):
        state = f"{count} object(s) visible" if count else "nothing visible"
        out(f"  {name:36} {state}")


async def seconds_until_release(session: AsyncSession) -> None:
    earliest = await session.scalar(select(func.min(Distribution.date_added)))
    if earliest is None:
        out("0")
        return
    remaining = (earliest - dt.datetime.now(dt.UTC)).total_seconds()
    out(str(max(0, int(remaining) + 1)))


async def poll(session: AsyncSession) -> None:
    """Simulate each member collecting, which is what writes a receipt."""
    now = dt.datetime.now(dt.UTC)
    orgs = (await session.execute(select(Organization).order_by(Organization.name))).scalars().all()
    for org in orgs:
        grants = await _grants(session, org)
        submission_ids = (
            (
                await session.execute(
                    select(Distribution.submission_id)
                    .join(Submission, Submission.id == Distribution.submission_id)
                    .where(visible_content_clause(grants, now))
                    .distinct()
                )
            )
            .scalars()
            .all()
        )
        if submission_ids:
            await record_retrievals(
                session,
                org_id=org.id,
                submission_ids=submission_ids,
                via=AckVia.TAXII,
                actor_ref="demo-collector",
                now=now,
            )
            await session.commit()
            out(f"  {org.name:36} collected {len(submission_ids)} submission(s), receipted")
        else:
            out(f"  {org.name:36} nothing to collect")


async def receipts(session: AsyncSession) -> None:
    rows = (
        await session.execute(
            select(
                Organization.name,
                Acknowledgment.ack_type,
                Acknowledgment.via,
                func.min(Acknowledgment.created_at),
            )
            .join(Organization, Organization.id == Acknowledgment.org_id)
            .group_by(Organization.name, Acknowledgment.ack_type, Acknowledgment.via)
            .order_by(Organization.name)
        )
    ).all()

    if not rows:
        out("  (no receipts yet)")
        return

    for name, ack_type, via, first_at in rows:
        verb = "retrieved" if ack_type is AckType.RETRIEVED else str(ack_type)
        out(f"  {name:36} {verb:12} via {via!s:6} at {first_at:%Y-%m-%d %H:%M:%S} UTC")


def _member_scope(grants: Mapping[uuid.UUID, Intervals], now: dt.datetime) -> Select[Any]:
    """Every object an organisation with ``grants`` may read now, as the server selects it."""
    return (
        select(StixObject)
        .join(Submission, Submission.id == StixObject.submission_id)
        .join(Distribution, Distribution.stix_object_id == StixObject.id)
        .where(visible_content_clause(grants, now))
    )


async def _grants(session: AsyncSession, org: Organization) -> Mapping[uuid.UUID, Intervals]:
    """The circles ``org`` belongs to now, with their intervals, as sign-in loads them."""
    return {
        circle_id: grant.intervals
        for circle_id, grant in (await load_circle_grants(session, org.id)).items()
    }


async def _members(session: AsyncSession) -> list[Organization]:
    query = select(Organization).where(Organization.org_type != OrgType.ADMIN)
    return list((await session.execute(query.order_by(Organization.name))).scalars().all())


async def page(session: AsyncSession) -> None:
    """Whether each member's page answers "what do we do", read as the server reads it."""
    now = dt.datetime.now(dt.UTC)
    for org in await _members(session):
        scope = _member_scope(await _grants(session, org), now)
        vulnerabilities = (
            await session.scalars(
                scope.with_only_columns(StixObject.stix_id)
                .where(StixObject.type == "vulnerability")
                .distinct()
            )
        ).all()
        if not vulnerabilities:
            out(f"  {org.name:36} no page: nothing reached it")
            continue
        readiness = await readiness_in(session, scope, vulnerabilities[0], now=now)
        groups = [
            name
            for name in ("remediation", "mitigation", "detection", "validation", "scoping")
            if getattr(readiness, name) is Availability.AVAILABLE
        ]
        answer = "says what to do" if has_something_to_do(readiness) else "nothing to do yet"
        out(f"  {org.name:36} {answer}: {', '.join(groups) or 'none'} available")


async def lead(session: AsyncSession) -> None:
    """Each member's lead over NVD, as its quarterly statement computes it."""
    now = dt.datetime.now(dt.UTC)
    for org in await _members(session):
        scope = _member_scope(await _grants(session, org), now)
        rows = (
            await session.execute(
                scope.with_only_columns(
                    StixObject.stix_id, Distribution.date_added, StixObject.raw
                ).where(StixObject.type == "vulnerability")
            )
        ).all()
        if not rows:
            out(f"  {org.name:36} nothing reached it, so no lead to report")
            continue
        firsts: dict[str, dt.datetime] = {}
        versions: dict[str, list[dict[str, Any]]] = {}
        for stix_id, date_added, raw in rows:
            firsts[stix_id] = min(firsts.get(stix_id, date_added), date_added)
            versions.setdefault(stix_id, []).append(raw)
        leads = [
            item_lead(stix_id, stix_id, first, versions[stix_id], something_to_do=False)
            for stix_id, first in firsts.items()
        ]
        days = sorted(item.nvd_lead_days for item in leads if item.nvd_lead_days is not None)
        median = days[len(days) // 2] if days else None
        ahead = f"{median:.0f} days ahead of NVD" if median is not None else "no NVD date yet"
        out(f"  {org.name:36} {len(leads)} advisories, {ahead}")


COMMANDS = {
    "page": page,
    "lead": lead,
    "community": community,
    "submission": submission,
    "visibility": visibility,
    "seconds_until_release": seconds_until_release,
    "poll": poll,
    "receipts": receipts,
}


async def main() -> int:
    # argv is [script, command]; anything else is a usage error.
    expected_argv = 2
    if len(sys.argv) != expected_argv or sys.argv[1] not in COMMANDS:
        out(f"usage: _query.py [{'|'.join(COMMANDS)}]")
        return 2

    engine = create_async_engine(DATABASE_URL)
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    try:
        async with factory() as session:
            await COMMANDS[sys.argv[1]](session)
    finally:
        await engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
