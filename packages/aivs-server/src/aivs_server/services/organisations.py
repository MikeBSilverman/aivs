"""Which organisations a caller is shown.

One listing for the API and the portal's roster screen, so the rule for who
sees which firms is written once.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aivs_server.auth.context import AuthContext
from aivs_server.auth.policy import is_isac_staff
from aivs_server.db.models import Organization

__all__ = ["organisations_listed_for"]


async def organisations_listed_for(session: AsyncSession, ctx: AuthContext) -> list[Organization]:
    """Every organisation for ISAC staff; for anyone else, only their own. By slug."""
    query = select(Organization).order_by(Organization.slug)
    if not is_isac_staff(ctx):
        query = query.where(Organization.id == ctx.org_id)
    return list((await session.execute(query)).scalars().all())
