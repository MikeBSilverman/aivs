"""The AIVS STIX extension definitions, served read-only to members (SF-107; Q49).

A member's TIP meets ``extension-definition--...`` ids in every object it
receives, and before this route could resolve them only by fetching the files
from the source repository. They are public there, so serving them costs
nothing; not serving them is adoption friction at exactly the step where a
member decides whether the extension properties are worth wiring in.

One path, not spliced into each collection's objects. TAXII envelopes carry
the stored objects and nothing else (``taxii-mapping.md`` section 5), and a
definition has no ``date_added``: added to a page it would either be re-sent on
every ``added_after`` poll or never be sent after the first, and the manifest,
``match[version]`` and the ``X-TAXII-Date-Added-*`` headers would each need a
rule for an object that is not stored. A separate path keeps the paging rules
of CLAUDE.md section 5 untouched.

The bundle is built once from the definition files in ``aivs_schemas`` -- the
same bytes the repository publishes, through the loaders that refuse a file
whose id does not match its constant -- and its id is derived from the ids it
carries, so every fetch is byte-identical until a definition changes.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable, Mapping
from functools import cache
from typing import Any, Final

from fastapi import APIRouter, Response

from aivs_schemas.extension.builders import (
    extension_definition_sdo,
    intel_extension_definition_sdo,
    provenance_1_1_extension_definition_sdo,
    provenance_extension_definition_sdo,
)
from aivs_server.auth.deps import AuthenticatedContext
from aivs_server.taxii.resources import STIX_MEDIA_TYPE

__all__ = ["SERVED_DEFINITIONS", "router"]

router = APIRouter(prefix="/api/v1/stix", tags=["stix"])

#: Every AIVS extension a served object can carry: the three a member may
#: submit, and provenance 1.1, which only the server writes. TLP 2.0's
#: definition is OASIS's, with a standard fixed id every consumer knows.
SERVED_DEFINITIONS: Final[tuple[Callable[[], Mapping[str, Any]], ...]] = (
    extension_definition_sdo,
    intel_extension_definition_sdo,
    provenance_extension_definition_sdo,
    provenance_1_1_extension_definition_sdo,
)

#: Names the bundle's id, derived from the ids it holds (uuid5), so it changes
#: when the set does and not between two fetches of the same set.
_BUNDLE_NAMESPACE: Final[uuid.UUID] = uuid.UUID("0f5d1f3e-6a0b-4f7e-9a59-2f3c5d9e8b14")


@cache
def definitions_bundle() -> bytes:
    """The served bundle, serialised once."""
    objects = [dict(load()) for load in SERVED_DEFINITIONS]
    ids = ",".join(sorted(str(item["id"]) for item in objects))
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(_BUNDLE_NAMESPACE, ids)}",
        "objects": objects,
    }
    return json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")


@router.get("/extension-definitions")
async def extension_definitions(ctx: AuthenticatedContext) -> Response:
    """The AIVS extension definitions as a STIX bundle, to any authenticated caller.

    ``ctx`` is unused but not optional: the definitions are public, yet the
    member-facing surface answers nobody unauthenticated, and one exception
    would be a route the authorization matrix has to argue rather than assert.
    """
    del ctx
    return Response(content=definitions_bundle(), media_type=STIX_MEDIA_TYPE)
