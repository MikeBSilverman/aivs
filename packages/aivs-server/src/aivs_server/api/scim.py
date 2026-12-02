"""The deprovision-only SCIM 2.0 endpoint for the member directory (Q46; SF-108).

Entra ID's and Okta's provisioning services call it to turn off a person who
left the directory. Neither can present a client certificate, so it is served
on the public listener and authenticated by one bearer token whose SHA-256 is
configured (``scim_token_sha256``). What it may do is in ``services.scim``.

Only the requests those services make for deprovisioning are served:

- ``GET /Users?filter=userName eq "..."``, to find the person (and, with no
  match, to test the connection);
- ``GET /Users/{id}``;
- ``PATCH`` and ``PUT /Users/{id}``, honouring ``active`` and nothing else;
- ``DELETE /Users/{id}``, which turns the person off: rows are evidence, and
  are never deleted.

``POST /Users`` is refused: people are created at their first sign-in. The
directory's own configuration should not send it (runbook §9.12).
"""

from __future__ import annotations

import re
import uuid
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse

from aivs_server.audit.log import AuditAction, record_independently
from aivs_server.auth.deps import SettingsDep, request_source_ip
from aivs_server.auth.staff_auth import (
    DirectoryPerson,
    directory_people_page,
    directory_person_view,
    set_directory_person_active,
)
from aivs_server.config import Settings
from aivs_server.services.scim import ScimRefusedError, requested_active, token_matches

__all__ = ["ScimError", "router", "scim_error_handler", "scim_error_response"]

SCIM_MEDIA_TYPE: Final[str] = "application/scim+json"
_USER_SCHEMA: Final[str] = "urn:ietf:params:scim:schemas:core:2.0:User"
_LIST_SCHEMA: Final[str] = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
_ERROR_SCHEMA: Final[str] = "urn:ietf:params:scim:api:messages:2.0:Error"
_PATCH_SCHEMA: Final[str] = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
#: The one filter served: what both directories send to find a person.
_USER_NAME_FILTER: Final[re.Pattern[str]] = re.compile(
    r'^\s*userName\s+eq\s+"([^"]{1,320})"\s*$', re.I
)
_MAX_PAGE: Final[int] = 100

router = APIRouter(prefix="/scim/v2", tags=["scim"])


class ScimError(Exception):
    """A SCIM-shaped refusal (RFC 7644 §3.12)."""

    def __init__(self, status_code: int, detail: str, scim_type: str | None = None) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.scim_type = scim_type


def scim_error_response(error: ScimError) -> JSONResponse:
    body: dict[str, Any] = {
        "schemas": [_ERROR_SCHEMA],
        "status": str(error.status_code),
        "detail": error.detail,
    }
    if error.scim_type is not None:
        body["scimType"] = error.scim_type
    return JSONResponse(body, status_code=error.status_code, media_type=SCIM_MEDIA_TYPE)


async def scim_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """The app's handler for ``ScimError``; registered in ``main.create_app``."""
    del request
    if not isinstance(exc, ScimError):  # pragma: no cover - registered for ScimError only
        raise exc
    return scim_error_response(exc)


def _scim(body: dict[str, Any], status_code: int = status.HTTP_200_OK) -> JSONResponse:
    return JSONResponse(body, status_code=status_code, media_type=SCIM_MEDIA_TYPE)


# ---------------------------------------------------------------------------
# The door
# ---------------------------------------------------------------------------
async def _directory(request: Request, settings: SettingsDep) -> str:
    """The member issuer, once the caller has shown the directory's token.

    Anything else is a 401, like every machine route without credentials,
    recorded on its own transaction so a refusal leaves a row. That includes
    an instance with no digest or no member issuer configured, where no token
    can be valid: the answer does not say whether SCIM is set up.
    """
    issuer = settings.oidc_member_issuer
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    digests = (settings.scim_token_sha256, settings.scim_token_sha256_previous)
    shown = scheme.lower() == "bearer" and token_matches(token.strip(), digests)
    if issuer is None or not shown:
        await _record_refused(request, settings)
        raise ScimError(status.HTTP_401_UNAUTHORIZED, "A valid bearer token is required")
    return issuer


async def _record_refused(request: Request, settings: Settings) -> None:
    await record_independently(
        action=AuditAction.AUTH_FAILURE,
        actor_type="anonymous",
        resource_type="scim",
        resource_id=request.url.path,
        source_ip=request_source_ip(request, settings),
        details={"reason": "scim_token"},
    )


DirectoryDep = Annotated[str, Depends(_directory)]


# ---------------------------------------------------------------------------
def _user(person: DirectoryPerson) -> dict[str, Any]:
    return {
        "schemas": [_USER_SCHEMA],
        "id": str(person.id),
        "userName": person.user_name,
        "active": person.active,
        "meta": {"resourceType": "User", "location": f"/scim/v2/Users/{person.id}"},
    }


def _user_name_filter(text: str | None) -> str | None:
    if text is None:
        return None
    matched = _USER_NAME_FILTER.fullmatch(text)
    if matched is None:
        raise ScimError(
            status.HTTP_400_BAD_REQUEST, 'Only userName eq "..." is supported', "invalidFilter"
        )
    return matched.group(1)


def _person_id(text: str) -> uuid.UUID:
    """The id as a UUID; anything else is the same 404 an unknown id gets."""
    try:
        return uuid.UUID(text)
    except ValueError as exc:
        raise ScimError(status.HTTP_404_NOT_FOUND, "Not found") from exc


def _found(person: DirectoryPerson | None) -> DirectoryPerson:
    if person is None:
        raise ScimError(status.HTTP_404_NOT_FOUND, "Not found")
    return person


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@router.get("/Users")
async def list_users(
    issuer: DirectoryDep,
    filter_text: Annotated[str | None, Query(alias="filter", max_length=400)] = None,
    start_index: Annotated[int, Query(alias="startIndex", ge=1)] = 1,
    count: Annotated[int, Query(ge=0)] = _MAX_PAGE,
) -> JSONResponse:
    """Find people the member issuer linked; with no match, an empty list."""
    total, people = await directory_people_page(
        issuer,
        user_name=_user_name_filter(filter_text),
        offset=start_index - 1,
        limit=min(count, _MAX_PAGE),
    )
    return _scim(
        {
            "schemas": [_LIST_SCHEMA],
            "totalResults": total,
            "startIndex": start_index,
            "itemsPerPage": len(people),
            "Resources": [_user(person) for person in people],
        }
    )


@router.get("/Users/{person_id}")
async def get_user(issuer: DirectoryDep, person_id: str) -> JSONResponse:
    return _scim(_user(_found(await directory_person_view(issuer, _person_id(person_id)))))


@router.post("/Users")
async def create_user(_issuer: DirectoryDep) -> JSONResponse:
    """Refused: a first sign-in creates people (identity-federation.md §5)."""
    raise ScimError(
        status.HTTP_403_FORBIDDEN,
        "AIVS does not create people over SCIM; they are created at first sign-in",
    )


@router.patch("/Users/{person_id}")
async def patch_user(issuer: DirectoryDep, person_id: str, request: Request) -> JSONResponse:
    """Honour ``active``; ignore every other attribute."""
    body = await _json_body(request)
    if _PATCH_SCHEMA not in body.get("schemas", []) or not isinstance(body.get("Operations"), list):
        raise ScimError(status.HTTP_400_BAD_REQUEST, "A PatchOp is required", "invalidSyntax")
    wanted = _active_requested(body["Operations"])
    return _scim(_user(await _set_active(issuer, person_id, wanted)))


@router.put("/Users/{person_id}")
async def put_user(issuer: DirectoryDep, person_id: str, request: Request) -> JSONResponse:
    """Okta deactivates with a whole resource; only its ``active`` is read."""
    body = await _json_body(request)
    wanted = (
        _active_requested([{"op": "replace", "path": "active", "value": body["active"]}])
        if "active" in body
        else None
    )
    return _scim(_user(await _set_active(issuer, person_id, wanted)))


@router.delete("/Users/{person_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(issuer: DirectoryDep, person_id: str) -> Response:
    """Turn the person off. Their rows are evidence and stay."""
    await _set_active(issuer, person_id, wanted=False)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def _json_body(request: Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except ValueError as exc:
        raise ScimError(status.HTTP_400_BAD_REQUEST, "Not JSON", "invalidSyntax") from exc
    if not isinstance(body, dict):
        raise ScimError(status.HTTP_400_BAD_REQUEST, "Not a SCIM resource", "invalidSyntax")
    return body


def _active_requested(operations: list[Any]) -> bool | None:
    try:
        return requested_active(operations)
    except ScimRefusedError as exc:
        raise ScimError(status.HTTP_400_BAD_REQUEST, str(exc), "invalidValue") from exc


async def _set_active(issuer: str, person_id: str, wanted: bool | None) -> DirectoryPerson:
    try:
        person = await set_directory_person_active(issuer, _person_id(person_id), wanted=wanted)
    except ScimRefusedError as exc:
        raise ScimError(status.HTTP_403_FORBIDDEN, str(exc)) from exc
    return _found(person)
