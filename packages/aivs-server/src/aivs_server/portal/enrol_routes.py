"""An invited person sets their own password and second factor (R21, L-P1).

The firm's administrator, or the ISAC's membership staff, invited the person
(``api.people``) and handed them a one-time code. Here, on their firm's
certificate, the person types it with the password they choose, and is shown
their new second factor's seed once. The certificate is what makes the code
useless outside the firm: ``staff_auth.complete_enrolment`` refuses a code
whose person is not in the certificate's organisation, with the one refusal
every other failure gets.

Served on the certificate listener only: the public listener's allow-list
does not name it, so a person enrolling by SSO's route never reaches it.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Annotated

from fastapi import APIRouter, Form, Request, Response, status
from fastapi.responses import HTMLResponse

from aivs_server.audit.log import AuditAction, record_independently
from aivs_server.auth.deps import (
    SessionDep,
    SettingsDep,
    request_certificate_fingerprint,
    request_source_ip,
)
from aivs_server.auth.passwords import MIN_PASSWORD_LENGTH, totp_provisioning_uri
from aivs_server.auth.secretbox import SecretBox
from aivs_server.auth.staff_auth import EnrolmentRejectedError, complete_enrolment
from aivs_server.config import Settings
from aivs_server.portal.shared import TEMPLATES, certificate_organisation, require_csrf

__all__ = ["router"]

router = APIRouter(prefix="/portal", tags=["portal"])

#: One message for every refusal: telling a caller whether the code was wrong,
#: spent, expired or another firm's says which codes exist.
ENROLMENT_REFUSED = "That code cannot be used here. Ask whoever invited you for a new one."
_CSRF_COOKIE = "aivs_enrol_csrf"


@router.get("/enrol", response_class=HTMLResponse)
async def enrol_form(request: Request, settings: SettingsDep) -> Response:
    """The enrolment form, with a CSRF token minted per render as the login form has."""
    return _form(request, settings, error=None, status_code=status.HTTP_200_OK)


@router.post("/enrol")
async def enrol(
    request: Request,
    settings: SettingsDep,
    session: SessionDep,
    code: Annotated[str, Form(max_length=200)],
    password: Annotated[str, Form(max_length=1024)],
    password_again: Annotated[str, Form(max_length=1024)],
    csrf_token: Annotated[str, Form()],
) -> Response:
    """Spend the code: set the password, and show the second factor's seed once."""
    require_csrf(csrf_token, request.cookies.get(_CSRF_COOKIE, ""))
    if password != password_again or len(password) < MIN_PASSWORD_LENGTH:
        message = f"The two passwords must match and be at least {MIN_PASSWORD_LENGTH} characters."
        return _form(request, settings, error=message, status_code=status.HTTP_400_BAD_REQUEST)
    fingerprint = request_certificate_fingerprint(request, settings)
    organisation = await certificate_organisation(session, fingerprint) if fingerprint else None
    if organisation is None:
        return await _refused(request, settings, "no_client_certificate")
    try:
        enrolled = await complete_enrolment(
            token=code.strip(),
            password=password,
            org_id=organisation.id,
            secret_box=SecretBox.from_settings(settings),
        )
    except EnrolmentRejectedError:
        return await _refused(request, settings, "enrolment_code")
    response = TEMPLATES.TemplateResponse(
        request,
        "enrolled.html",
        {
            "request": request,
            "instance_name": settings.instance_name,
            "seed": enrolled.totp_seed,
            "uri": totp_provisioning_uri(
                enrolled.totp_seed,
                operator_email=enrolled.email,
                instance_name=settings.instance_name,
            ),
        },
    )
    response.delete_cookie(_CSRF_COOKIE, path="/portal")
    return response


async def _refused(request: Request, settings: Settings, reason: str) -> Response:
    """The one refusal, with the specific reason recorded privately."""
    await record_independently(
        action=AuditAction.OPERATOR_ENROLMENT_REFUSED,
        actor_type="anonymous",
        outcome="failure",
        request_id=request.scope.get("aivs_request_id"),
        source_ip=request_source_ip(request, settings),
        details={"reason": reason},
    )
    return _form(
        request, settings, error=ENROLMENT_REFUSED, status_code=status.HTTP_401_UNAUTHORIZED
    )


def _form(request: Request, settings: Settings, *, error: str | None, status_code: int) -> Response:
    token = uuid.uuid4().hex
    response = TEMPLATES.TemplateResponse(
        request,
        "enrol.html",
        {
            "request": request,
            "instance_name": settings.instance_name,
            "csrf_token": token,
            "error": error,
            "min_password_length": MIN_PASSWORD_LENGTH,
        },
        status_code=status_code,
    )
    response.set_cookie(
        _CSRF_COOKIE,
        hashlib.sha256(token.encode("utf-8")).hexdigest(),
        max_age=600,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/portal",
    )
    return response
