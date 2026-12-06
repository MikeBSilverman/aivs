"""Application factory and process entry point.

Everything that decides how AIVS behaves at the edge is assembled here: the
middleware stack, the exception handlers, and the routers. Two choices are worth
justifying because a reader will wonder:

**Interactive API documentation is disabled in production.** FastAPI's ``/docs``
and ``/openapi.json`` are unauthenticated by construction, and the schema
enumerates every endpoint including the administrative ones. The specification
is published to members as a file instead, so they lose nothing.

**No exception detail ever reaches a client in production.** The handlers below
log the full traceback server-side and return a fixed body. An error message
that quotes a database constraint or a file path is a free schema disclosure.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import httpx
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from aivs_server.api import (
    acknowledgments,
    admin,
    audit,
    connection_health,
    contributions,
    coordination,
    documents,
    evidence,
    exports,
    extension_definitions,
    isac_records,
    lead_time,
    lint,
    meta,
    notification_settings,
    people,
    proposals,
    scim,
    search,
    sector_events,
    submissions,
    telemetry,
    triage,
    vulnerabilities,
)
from aivs_server.audit.log import AuditAction, record_denial
from aivs_server.auth.attribution_key import AttributionKey, ForeignAttributionKeyError
from aivs_server.auth.deps import request_source_ip
from aivs_server.auth.policy import PolicyDeniedError
from aivs_server.config import Settings, get_settings
from aivs_server.db.clock import database_now
from aivs_server.db.engine import (
    PrivilegeRefusedError,
    dispose_engine,
    get_engine,
    get_member_engine,
    get_sessionmaker,
    session_scope,
)
from aivs_server.db.row_security import load_claim_signer
from aivs_server.logging_config import configure_logging
from aivs_server.middleware import (
    BodySizeLimitMiddleware,
    RequestContextMiddleware,
    SecurityHeadersMiddleware,
    security_headers_for,
)
from aivs_server.notify.digest import send_due_digests
from aivs_server.notify.dispatcher import dispatch_pending
from aivs_server.notify.email import dispatch_pending_email
from aivs_server.observability import run_periodically
from aivs_server.portal import admin_routes as portal_admin_routes
from aivs_server.portal import document_routes as portal_document_routes
from aivs_server.portal import enrol_routes as portal_enrol_routes
from aivs_server.portal import login_routes as portal_login_routes
from aivs_server.portal import reading_routes as portal_reading_routes
from aivs_server.portal import routes as portal_routes
from aivs_server.portal import sso_routes as portal_sso_routes
from aivs_server.portal import submission_routes as portal_submission_routes
from aivs_server.portal import vulnerability_routes as portal_vulnerability_routes
from aivs_server.services.attribution import values_under_other_keys
from aivs_server.services.audit_read_summary import summarise_audit_reads
from aivs_server.services.detections import detection_rules, run_detections
from aivs_server.services.email_intake import MailIntake, read_mailbox
from aivs_server.services.embargo import sweep_due_embargoes
from aivs_server.services.imap_mailbox import ImapMailbox
from aivs_server.services.mail_domain_changes import linked_accounts, record_domain_plan
from aivs_server.services.model_provider import provider_from_settings
from aivs_server.services.model_triage import model_triage_pending
from aivs_server.services.posture import publish_postures
from aivs_server.services.publication import PublicationPausedError
from aivs_server.services.salesforce import SalesforceLogin, fetch_claimed_domains
from aivs_server.services.telemetry import publish_telemetry
from aivs_server.services.triage import triage_pending
from aivs_server.taxii import router as taxii_router

__all__ = ["create_app"]

logger = logging.getLogger(__name__)

#: TAXII 2.1 requires this exact media type on responses, including errors.
#: The native API uses it too so a client never has to branch on which surface
#: produced a failure.
TAXII_MEDIA_TYPE: Final[str] = "application/taxii+json;version=2.1"


def _error_response(status_code: int, title: str, **extra: Any) -> JSONResponse:
    """Build a TAXII-shaped error response.

    The TAXII 2.1 ``error`` resource requires only ``title``; ``http_status`` is
    optional but must match the response status when present.
    """
    body: dict[str, Any] = {"title": title, "http_status": str(status_code)}
    body.update(extra)
    return JSONResponse(status_code=status_code, content=body, media_type=TAXII_MEDIA_TYPE)


def _unwrapped_error_response(
    request: Request, status_code: int, title: str, **extra: Any
) -> JSONResponse:
    """An error response for a handler that does not traverse the middleware.

    Starlette routes the ``Exception`` handler to ``ServerErrorMiddleware``,
    which sits outside the user middleware stack, so neither
    ``SecurityHeadersMiddleware`` nor ``RequestContextMiddleware`` sees what it
    returns. Both are reapplied here rather than left to a layer that will not
    run.
    """
    response = _error_response(status_code, title, **extra)
    for name, value in security_headers_for(request.url.path):
        response.headers[name.decode("ascii")] = value.decode("ascii")

    request_id = request.scope.get("aivs_request_id")
    if isinstance(request_id, str):
        response.headers[request.app.state.settings.header_request_id] = request_id

    return response


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Start and stop process-wide resources."""
    settings: Settings = app.state.settings
    configure_logging(settings.log_level)
    logger.info(
        "starting AIVS",
        extra={"environment": settings.environment, "instance": settings.instance_name},
    )
    # Construct both engines eagerly so a bad database URL fails at startup
    # rather than on a member's first request.
    get_engine()
    get_member_engine()
    # The member path's claims are signed with a key only the staff login
    # reads (R32): read it now, so a database without one fails at startup.
    async with get_sessionmaker()() as staff:
        await load_claim_signer(staff)
    await refuse_values_under_other_keys(AttributionKey.from_settings(settings))

    background = [
        asyncio.create_task(run_periodically(component.name, component.interval, component.work))
        for component in background_components(settings)
    ]
    try:
        yield
    finally:
        for task in background:
            task.cancel()
        for task in background:
            with suppress(asyncio.CancelledError):
                await task
        await dispose_engine()
        logger.info("stopped AIVS")


async def refuse_values_under_other_keys(key: AttributionKey) -> None:
    """Refuse to start while any owner tag or token is under a key other than ``key``.

    That is a rotation half done, or the wrong key file mounted. Served, every
    member's submissions would fault on "is this mine?", and ingest would store
    a member's new versions under a token its old ones do not carry, so its own
    object would read as another owner's.
    """
    async with session_scope() as session:
        foreign = await values_under_other_keys(session, key)
    if foreign:
        msg = (
            f"{', '.join(foreign)} hold values under an attribution key other than "
            f"{key.key_id}: mount the key they were made with, or finish the rekey "
            "(python -m aivs_server.rekey_attribution, runbook section 7.4a)"
        )
        raise ForeignAttributionKeyError(msg)


@dataclass(frozen=True, slots=True)
class BackgroundComponent:
    name: str
    interval: dt.timedelta
    work: Callable[[], Awaitable[object]]


def background_components(settings: Settings) -> list[BackgroundComponent]:
    """Every job the process runs unattended.

    Each goes through run_periodically, so each reports into the health
    registry /readyz, /metrics and the status page read. Separate tasks
    because they fail independently: a dead dispatcher must not stop embargoes
    being marked released, nor a dead sweeper stop alerts. Named here, not
    inline in the lifespan, so a test can see the list.
    """
    return [
        BackgroundComponent(
            "embargo_sweeper",
            dt.timedelta(seconds=settings.embargo_sweep_interval_seconds),
            _sweep_embargoes,
        ),
        BackgroundComponent(
            "webhook_dispatcher",
            dt.timedelta(seconds=settings.webhook_dispatch_interval_seconds),
            lambda: _dispatch_webhooks(settings),
        ),
        BackgroundComponent(
            "notification_digest",
            dt.timedelta(seconds=settings.digest_interval_seconds),
            lambda: _send_digests(settings),
        ),
        BackgroundComponent(
            "email_dispatcher",
            dt.timedelta(seconds=settings.email_dispatch_interval_seconds),
            lambda: _dispatch_email(settings),
        ),
        BackgroundComponent(
            "published_counts",
            dt.timedelta(seconds=settings.count_publish_interval_seconds),
            _publish_counts,
        ),
        BackgroundComponent(
            "detections",
            dt.timedelta(seconds=settings.detection_interval_seconds),
            lambda: _run_detections(settings),
        ),
        BackgroundComponent(
            "triage",
            dt.timedelta(seconds=settings.triage_interval_seconds),
            _triage_submissions,
        ),
        BackgroundComponent(
            "model_triage",
            dt.timedelta(seconds=settings.model_triage_interval_seconds),
            lambda: _model_triage(settings),
        ),
        BackgroundComponent(
            "email_intake",
            dt.timedelta(seconds=settings.email_intake_interval_seconds),
            lambda: _read_intake_mailbox(settings),
        ),
        BackgroundComponent(
            "audit_read_summary",
            dt.timedelta(seconds=settings.audit_read_summary_interval_seconds),
            _summarise_audit_reads,
        ),
        BackgroundComponent(
            "salesforce_domains",
            dt.timedelta(seconds=settings.salesforce_sync_interval_seconds),
            lambda: _read_salesforce_domains(settings),
        ),
    ]


async def _publish_counts() -> None:
    """Republish the k-anonymous counts that enough organisations' changes have moved.

    Telemetry milestones are announced here too, from the counts just
    published, so an announcement never carries a live count's timing.
    """
    async with session_scope() as session:
        now = await database_now(session)
        await publish_telemetry(session, now=now)
        await publish_postures(session, now=now)


async def _triage_submissions() -> None:
    """Read what members handed to the ISAC, and return what they can fix themselves."""
    key = AttributionKey.from_settings(get_settings())
    async with session_scope() as session:
        await triage_pending(session, key, now=await database_now(session))


async def _model_triage(settings: Settings) -> None:
    """Let a model read what the first pass read, in shadow; nothing at all with no provider."""
    provider = provider_from_settings(settings)
    if provider is None:
        return
    async with session_scope() as session:
        await model_triage_pending(
            session,
            provider,
            hourly_limit=settings.ai_hourly_calls_per_org,
            now=await database_now(session),
        )


async def _read_intake_mailbox(settings: Settings) -> None:
    """Turn members' emails into drafts. Nothing to do unless a mailbox is configured."""
    intake = MailIntake.from_settings(settings)
    if intake is None:
        return
    mailbox = await asyncio.to_thread(ImapMailbox.connect, intake.login)
    try:
        await read_mailbox(
            mailbox,
            intake=intake,
            key=AttributionKey.from_settings(settings),
            sessions=session_scope,
        )
    finally:
        await asyncio.to_thread(mailbox.close)


async def _read_salesforce_domains(settings: Settings) -> None:
    """Propose what Salesforce lists for members' mail domains (Q44). Nothing to do
    unless the sync is configured.

    Three steps, so no transaction is held open across the network: which
    Accounts are linked, what Salesforce lists for them, and what to propose.
    """
    login = SalesforceLogin.from_settings(settings)
    if login is None:
        return
    async with session_scope() as session:
        accounts = await linked_accounts(session)
    async with httpx.AsyncClient(timeout=login.timeout_seconds) as client:
        claimed = await fetch_claimed_domains(client, login, accounts, now=dt.datetime.now(dt.UTC))
    async with session_scope() as session:
        await record_domain_plan(
            session, claimed_by_account=claimed, now=await database_now(session)
        )


async def _summarise_audit_reads() -> None:
    """Serve who read the audit trail, in both audit-stream modes."""
    async with session_scope() as session:
        await summarise_audit_reads(session)


async def _sweep_embargoes() -> None:
    """Hold pending embargoes whose content no longer passes, and mark due ones
    released. Releasing is bookkeeping: content becomes visible the instant its
    ``date_added`` passes, whether or not this runs. See services.embargo."""
    key = AttributionKey.from_settings(get_settings())
    async with session_scope() as session:
        await sweep_due_embargoes(session, key)


async def _dispatch_webhooks(settings: Settings) -> None:
    async with session_scope() as session:
        await dispatch_pending(session, settings, now=dt.datetime.now(dt.UTC))


async def _send_digests(settings: Settings) -> None:
    """Send each organisation's held notices once its digest window closes."""
    async with session_scope() as session:
        await send_due_digests(
            session,
            now=await database_now(session),
            daily_hour=settings.digest_daily_hour_utc,
            base_url=settings.public_base_url,
            instance_name=settings.instance_name,
            email_enabled=settings.smtp_host is not None,
        )


async def _dispatch_email(settings: Settings) -> None:
    async with session_scope() as session:
        await dispatch_pending_email(session, settings, now=dt.datetime.now(dt.UTC))


async def _run_detections(settings: Settings) -> None:
    async with session_scope() as session:
        await run_detections(
            session,
            now=dt.datetime.now(dt.UTC),
            quarantine_policy=settings.detection_quarantine_policy,
            rules=detection_rules(AttributionKey.from_settings(settings)),
        )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the ASGI application.

    Accepts an explicit ``settings`` so tests can construct an app without
    mutating process environment variables.
    """
    settings = settings or get_settings()
    # Permit only dev, never "deny only production" -- the same allow-list shape
    # validate_production_posture uses, and for the same reason. A staging
    # instance for a financial-sector ISAC mirrors production and holds real
    # embargoed intelligence; serving it an unauthenticated /openapi.json
    # publishes the entire admin surface and every response model.
    show_docs = settings.environment == "dev"

    app = FastAPI(
        title="AIVS",
        summary="ISAC vulnerability intelligence, from pre-CVE early warning onward",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs" if show_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if show_docs else None,
    )
    app.state.settings = settings

    # Middleware is applied outermost-last, so this order nests request
    # correlation outside security headers, which in turn sit outside the
    # body-size limit.
    # Request correlation is outermost so that even a body-size rejection is
    # logged with an id, and security headers wrap that rejection so no response
    # can escape without them.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestContextMiddleware, settings=settings)

    _register_exception_handlers(app, settings)

    app.include_router(meta.public_router)
    app.include_router(meta.router)
    # Before submissions.router: its /submissions/{submission_id} would
    # otherwise match "lint" first.
    app.include_router(lint.router)
    app.include_router(telemetry.router)
    app.include_router(submissions.router)
    app.include_router(acknowledgments.router)
    app.include_router(audit.router)
    app.include_router(evidence.router)
    app.include_router(vulnerabilities.router)
    app.include_router(search.router)
    app.include_router(triage.router)
    app.include_router(admin.router)
    app.include_router(contributions.router)
    app.include_router(isac_records.router)
    app.include_router(exports.router)
    app.include_router(connection_health.router)
    app.include_router(notification_settings.router)
    app.include_router(sector_events.router)
    app.include_router(lead_time.router)
    app.include_router(people.router)
    app.include_router(coordination.router)
    app.include_router(documents.router)
    app.include_router(proposals.router)
    app.include_router(extension_definitions.router)
    app.include_router(portal_enrol_routes.router)
    # Where portal/routes.py's routes were before it was split, in its order.
    app.include_router(portal_login_routes.router)
    app.include_router(portal_routes.router)
    app.include_router(portal_submission_routes.router)
    app.include_router(portal_admin_routes.router)
    app.include_router(portal_sso_routes.router)
    app.include_router(scim.router)
    # SCIM clients read RFC 7644's error shape, not TAXII's.
    app.add_exception_handler(scim.ScimError, scim.scim_error_handler)
    app.include_router(portal_vulnerability_routes.router)
    app.include_router(portal_reading_routes.router)
    app.include_router(portal_document_routes.router)
    app.include_router(taxii_router.router)

    # Served from the package so a deployment needs no separate asset step.
    app.mount(
        "/portal/static",
        StaticFiles(directory=str(Path(portal_routes.__file__).parent / "static")),
        name="portal-static",
    )

    return app


def _register_exception_handlers(app: FastAPI, settings: Settings) -> None:
    """Install handlers that keep internal detail server-side."""

    @app.exception_handler(PolicyDeniedError)
    async def _policy_denied(request: Request, exc: PolicyDeniedError) -> JSONResponse:
        """Turn an authorization refusal into a 403 that says nothing useful.

        The specific rule that refused is recorded in the audit log. The caller
        learns only that it was refused -- enumerating which check failed would
        let an attacker map the policy by probing.
        """
        await record_denial(
            reason=exc.reason,
            action=AuditAction.ACCESS_DENIED,
            ctx=getattr(request.state, "auth_context", None),
            request_id=request.scope.get("aivs_request_id"),
            source_ip=request_source_ip(request, request.app.state.settings),
            route=request.url.path,
        )
        return _error_response(status.HTTP_403_FORBIDDEN, "Forbidden")

    @app.exception_handler(PublicationPausedError)
    async def _publication_paused(
        request: Request,  # noqa: ARG001 - required by the handler signature
        exc: PublicationPausedError,  # noqa: ARG001 - the type is the message
    ) -> JSONResponse:
        """A paused instance is a state the operator chose, not a server fault.

        Reported as 409 with the cause named, so the editor who tried to
        distribute knows why it did not happen rather than reading a 500.
        """
        return _error_response(status.HTTP_409_CONFLICT, "Distribution is paused instance-wide")

    @app.exception_handler(RequestValidationError)
    async def _validation_error(
        request: Request,  # noqa: ARG001 - required by the handler signature
        exc: RequestValidationError,
    ) -> JSONResponse:
        """Report malformed input without echoing it back.

        Pydantic's default error payload includes the offending input value.
        Reflecting attacker-supplied content into a response is how a JSON API
        becomes an injection vector for whatever consumes its errors, so only
        the location and the message survive.
        """
        problems = [
            {
                "location": ".".join(str(part) for part in error.get("loc", ())),
                "message": str(error.get("msg", "invalid value")),
            }
            for error in exc.errors()[:20]
        ]
        return _error_response(
            status.HTTP_400_BAD_REQUEST, "Request validation failed", details={"errors": problems}
        )

    @app.exception_handler(HTTPException)
    async def _http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        """Render HTTPException in the TAXII error shape, auditing a refused lookup.

        A 404 to a caller who authenticated is the refusal that must look like
        absence; recording it is how the ``not_found_burst`` detection sees
        someone enumerating identifiers. An unauthenticated 404 has no actor to
        attribute and is left to the access log. Today none reaches here: every
        route that raises 404 authenticates first, and an unknown path raises
        Starlette's own HTTPException, which this handler does not receive. The
        guard keeps a future public route from writing actorless rows.
        """
        ctx = getattr(request.state, "auth_context", None)
        if exc.status_code == status.HTTP_404_NOT_FOUND and ctx is not None:
            await record_denial(
                reason="not_found",
                action=AuditAction.ACCESS_NOT_FOUND,
                ctx=ctx,
                request_id=request.scope.get("aivs_request_id"),
                source_ip=request_source_ip(request, request.app.state.settings),
                route=request.url.path,
            )
        headers = getattr(exc, "headers", None) or {}
        response = _error_response(exc.status_code, str(exc.detail))
        for key, value in headers.items():
            response.headers[key] = value
        return response

    @app.exception_handler(PrivilegeRefusedError)
    async def _privilege_refused(request: Request, exc: PrivilegeRefusedError) -> JSONResponse:
        """A grant the request needed and its login lacks: the server's fault, logged by name.

        The line an operator triaging a 500 looks for (runbook section 9): which
        table and which operation, and the request's correlation id; never the
        statement's values, which ``hide_parameters`` keeps out of it anyway.
        """
        logger.error(
            "database refused a privilege",
            extra={
                "request_id": request.scope.get("aivs_request_id"),
                "path": request.url.path,
                "db_operation": exc.operation,
                "db_table": exc.table,
            },
        )
        return _error_response(status.HTTP_500_INTERNAL_SERVER_ERROR, "Internal server error")

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        """Last resort: log everything, disclose nothing."""
        logger.exception(  # noqa: LOG004 - a FastAPI exception handler is an
            # exception context; ruff cannot see the framework's try/except.
            "unhandled exception",
            extra={"path": request.url.path, "method": request.method},
        )
        if settings.dev_expose_error_detail:
            # Gated to non-production by Settings.validate_production_posture.
            return _unwrapped_error_response(
                request,
                status.HTTP_500_INTERNAL_SERVER_ERROR,
                "Internal server error",
                details={"exception": type(exc).__name__, "message": str(exc)},
            )
        return _unwrapped_error_response(
            request, status.HTTP_500_INTERNAL_SERVER_ERROR, "Internal server error"
        )


def main() -> None:  # pragma: no cover - process entry point
    """Run the server with uvicorn.

    The bind address comes from settings. Its default binds all interfaces
    because the container's network namespace is the boundary: compose
    publishes no host port for this service, so the only route in is the
    reverse proxy. Outside a container, set AIVS_BIND_HOST explicitly.
    """
    import uvicorn  # noqa: PLC0415 - deferred so importing this module as a
    # library (tests, the app factory) does not pull in a web server.

    settings = get_settings()
    configure_logging(settings.log_level)
    uvicorn.run(
        "aivs_server.main:create_app",
        factory=True,
        host=settings.bind_host,
        port=settings.bind_port,
        log_config=None,
        access_log=False,  # RequestContextMiddleware logs every request (aivs_server.access)
        server_header=False,
        date_header=True,
        # Uvicorn defaults this to True, with FORWARDED_ALLOW_IPS defaulting to
        # 127.0.0.1, which lets ProxyHeadersMiddleware rewrite scope["client"]
        # from X-Forwarded-For. That address is the sole input to
        # peer_is_trusted_proxy and the source_ip on every audit row, and this
        # application derives the member's address from headers deliberately and
        # separately. Nothing here ever wants the server rewriting the TCP peer
        # underneath it: with nginx on loopback it would swap in the member's
        # address and 401 every request; with FORWARDED_ALLOW_IPS=* it would let
        # a client-supplied header satisfy the peer allowlist.
        proxy_headers=False,
    )
