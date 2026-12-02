"""The AIVS extension definitions, served read-only to members (SF-107; Q49).

A member's TIP must be able to resolve every AIVS extension id an object it
receives can carry, from the instance it receives it from, and get the same
definition the repository publishes.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aivs_schemas.extension import builders
from aivs_schemas.tlp import TLP20_EXTENSION_DEFINITION_ID
from tests.conftest import proxy_headers

pytestmark = [pytest.mark.db, pytest.mark.requirement("SF-107")]

PATH = "/api/v1/stix/extension-definitions"
DEFINITIONS = Path(builders.__file__).parent


def aivs_extension_ids() -> set[str]:
    """Every AIVS extension id a served object can carry: what members may
    submit, and what only the server writes."""
    submittable = set(builders.ALLOWED_EXTENSION_IDS) - {TLP20_EXTENSION_DEFINITION_ID}
    return submittable | {builders.AIVS_PROVENANCE_1_1_EXTENSION_ID}


@pytest.fixture
async def member(make_org, make_cert):
    org = await make_org("definitions-reader")
    pem, _ = await make_cert(org)
    return proxy_headers(pem)


async def test_a_member_resolves_every_aivs_extension_id_to_the_published_file(client, member):
    response = await client.get(PATH, headers=member)

    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/stix+json")
    bundle = response.json()
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    served = {item["id"]: item for item in bundle["objects"]}
    assert set(served) == aivs_extension_ids()
    published = [json.loads(path.read_text()) for path in DEFINITIONS.glob("definition*.json")]
    assert {item["id"]: item for item in published} == served


async def test_the_bundle_is_the_same_bytes_on_every_fetch(client, member):
    first = await client.get(PATH, headers=member)
    second = await client.get(PATH, headers=member)

    assert first.content == second.content


async def test_it_is_read_only(client, member):
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        response = await client.request(method, PATH, headers=member, json={})
        assert response.status_code == 405, (method, response.text)


async def test_nobody_unauthenticated_reads_it(client):
    assert (await client.get(PATH)).status_code == 401
