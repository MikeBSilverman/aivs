"""Signing in to the portal with a password, and signing out.

A password sign-in is bound to the client certificate presented with it: the
session is refused on any later request carrying a different certificate
(``portal.shared.current_session``). Federated sign-in is ``sso_routes``.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Annotated

from fastapi import APIRouter, Form, Request, Response, status
from fastapi.responses import HTMLResponse

from aivs_server.audit.log import AuditAction, account_reference, record_independently
from aivs_server.auth.deps import (
    SessionDep,
    SettingsDep,
    request_certificate_fingerprint,
    request_source_ip,
)
from aivs_server.auth.secretbox import SecretBox
from aivs_server.auth.sessions import SessionRejectedError
from aivs_server.auth.staff_auth import sign_in_with_password, sign_out
from aivs_server.config import Settings
from aivs_server.portal.shared import (
    LOGIN_FAILED,
    TEMPLATES,
    any_session,
    certificate_organisation,
    redirect_within_portal,
    require_csrf,
    signed_out_response,
)

__all__ = ["router"]

router = APIRouter(prefix="/portal", tags=["portal"])


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------
@router.get("/login", response_class=HTMLResponse)
async def login_form(request: Request, settings: SettingsDep) -> Response:
    """Render the sign-in form.

    A CSRF token is minted per render and stored in a short-lived cookie, so the
    login form is protected before a session exists.
    """
    token = uuid.uuid4().hex
    response = TEMPLATES.TemplateResponse(
        request,
        "login.html",
        {
            "request": request,
            "instance_name": settings.instance_name,
            "csrf_token": token,
            "error": None,
            "email": None,
            "notices": [],
        },
    )
    response.set_cookie(
        "aivs_login_csrf",
        hashlib.sha256(token.encode("utf-8")).hexdigest(),
        max_age=600,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/portal",
    )
    return response


@router.post("/login")
async def login(
    request: Request,
    settings: SettingsDep,
    session: SessionDep,
    email: Annotated[str, Form()],
    password: Annotated[str, Form()],
    totp_code: Annotated[str, Form()],
    csrf_token: Annotated[str, Form()],
) -> Response:
    """Verify credentials and establish a session bound to the certificate."""
    expected = request.cookies.get("aivs_login_csrf", "")
    require_csrf(csrf_token, expected)

    fingerprint = request_certificate_fingerprint(request, settings)
    if fingerprint is None:
        # No certificate, no session: the binding established below is what makes
        # the password and the transport two independent factors.
        return await _login_failure(request, settings, email, "no_client_certificate")

    org = await certificate_organisation(session, fingerprint)
    if org is None:
        return await _login_failure(request, settings, email, "no_client_certificate")

    # On the staff login (``auth.staff_auth``): the member login cannot read a
    # password hash, or write anyone's lockout counter.
    try:
        established = await sign_in_with_password(
            settings,
            email=email,
            password=password,
            totp_code=totp_code,
            org_id=org.id,
            cert_fingerprint=fingerprint,
            secret_box=SecretBox.from_settings(settings),
            source_ip=request_source_ip(request, settings),
            user_agent=request.headers.get("user-agent"),
        )
    except SessionRejectedError as exc:
        return await _login_failure(request, settings, email, exc.reason)

    await record_independently(
        action=AuditAction.LOGIN_SUCCESS,
        actor_type="operator",
        actor_id=str(established.operator_id),
        org_id=org.id,
        outcome="success",
        request_id=request.scope.get("aivs_request_id"),
        source_ip=request_source_ip(request, settings),
    )

    response = redirect_within_portal("/portal/")
    response.set_cookie(
        settings.session_cookie_name,
        established.token,
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/portal",
    )
    response.set_cookie(
        "aivs_csrf",
        established.csrf_token,
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/portal",
    )
    response.delete_cookie("aivs_login_csrf", path="/portal")
    return response


async def _login_failure(request: Request, settings: Settings, email: str, reason: str) -> Response:
    """Render the one failure message, and record the specific reason privately."""
    await record_independently(
        action=AuditAction.LOGIN_FAILURE,
        actor_type="anonymous",
        outcome="failure",
        request_id=request.scope.get("aivs_request_id"),
        source_ip=request_source_ip(request, settings),
        details={"reason": reason, "account": account_reference(email, settings)},
    )
    token = uuid.uuid4().hex
    response = TEMPLATES.TemplateResponse(
        request,
        "login.html",
        {
            "request": request,
            "instance_name": settings.instance_name,
            "csrf_token": token,
            "error": LOGIN_FAILED,
            "email": email,
            "notices": [],
        },
        status_code=status.HTTP_401_UNAUTHORIZED,
    )
    response.set_cookie(
        "aivs_login_csrf",
        hashlib.sha256(token.encode("utf-8")).hexdigest(),
        max_age=600,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/portal",
    )
    return response


@router.post("/logout")
async def logout(
    request: Request,
    settings: SettingsDep,
    csrf_token: Annotated[str, Form()],
) -> Response:
    """End the session and clear its cookies.

    POST with a CSRF token, like every other state change here. Revoking a
    session is a write, and it was the one route that did it on a GET. The
    SameSite=Strict cookie meant a cross-site request carried no session and hit
    the no-op branch, so this was never exploitable -- but that made the
    protection incidental, resting on a cookie attribute rather than on the check
    every sibling route performs.
    """
    # Any session may end itself, an auditor's included.
    ctx, csrf_hash = await any_session(request, settings)
    require_csrf(csrf_token, csrf_hash)

    token = request.cookies.get(settings.session_cookie_name)
    if token:
        await sign_out(token)
        # The context names who signed out. Without it the row was anonymous,
        # and a sign-out could not be tied to the operator or the firm.
        await record_independently(
            action=AuditAction.LOGOUT,
            ctx=ctx,
            outcome="success",
            request_id=request.scope.get("aivs_request_id"),
            source_ip=request_source_ip(request, settings),
        )
    response = signed_out_response(ctx)
    response.delete_cookie(settings.session_cookie_name, path="/portal")
    response.delete_cookie("aivs_csrf", path="/portal")
    return response
