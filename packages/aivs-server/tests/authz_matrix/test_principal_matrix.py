"""The authorization matrix: every kind of caller against every class of route.

``test_authz_matrix.py`` proves the deny side at the door -- no credentials, a
forged proxy secret, a suspended organisation -- with placeholder identifiers,
so it also shows refusal comes before any lookup. It cannot say what each kind
of caller *may* do. This module can: each principal is sent to every route
against a seeded instance whose targets exist, and every answer is compared
with one expected outcome per (principal, class, surface). It fails if a role
gains a power, and equally if a role loses one it should have.

Not claims of this matrix, and never described as such: what a listing
contains (it proves a listing answers, and filtering is a clause test);
visibility within content a caller may read; audit content; and anything
behind a route that does not exist yet.
"""

from __future__ import annotations

import enum
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response

from aivs_server.main import create_app
from tests.authz_matrix.principals import PLANNED_PRINCIPALS, Principal
from tests.authz_matrix.routes import ROUTES, SURFACE_FLOORS, RouteCase, RouteClass
from tests.authz_matrix.test_authz_matrix import walk_routes
from tests.authz_matrix.world import build_world
from tests.sso_support import FakeIdp, sso_settings

pytestmark = [pytest.mark.db, pytest.mark.authz]


class Outcome(enum.StrEnum):
    ALLOWED = "allowed"
    UNAUTHENTICATED = "401"
    FORBIDDEN = "403"
    NOT_FOUND = "404"
    SIGN_IN_REDIRECT = "redirect to sign-in"


A, U, F, N, S = (
    Outcome.ALLOWED,
    Outcome.UNAUTHENTICATED,
    Outcome.FORBIDDEN,
    Outcome.NOT_FOUND,
    Outcome.SIGN_IN_REDIRECT,
)
P = Principal

#: Refused before anything else is looked at: no usable identity, or an
#: organisation that is not active. 401 on the machine surface, a redirect to
#: sign in on the portal -- the difference is asserted, not exempted.
REFUSED_AT_THE_DOOR: frozenset[Principal] = frozenset(
    {P.ANONYMOUS, P.FORGED_PROXY_SECRET, P.PENDING_ORG, P.SUSPENDED_ORG, P.QUARANTINED_ORG}
)

#: A certificate with no signed-in human. The portal needs a person, so every
#: portal route redirects these to sign in.
CERTIFICATE_ONLY: frozenset[Principal] = frozenset(
    {P.MEMBER_MACHINE, P.PEER_MACHINE, P.ADMIN_CERTIFICATE, P.AUTOMATION_MACHINE}
)

_MEMBER = (P.MEMBER_MACHINE, P.MEMBER_ANALYST, P.MEMBER_ORG_ADMIN)
_ISAC = (P.ISAC_ANALYST, P.ISAC_EDITOR, P.ISAC_MEMBERSHIP, P.SYSTEM_ADMIN)
_PAST_THE_DOOR = (*_MEMBER, P.PEER_MACHINE, P.ADMIN_CERTIFICATE, P.AUTOMATION_MACHINE, *_ISAC)


def _row(default: Outcome, **overrides: Outcome) -> dict[Principal, Outcome]:
    """One class's answers for every principal past the door."""
    by_name = {principal.name: principal for principal in _PAST_THE_DOOR}
    row = dict.fromkeys(_PAST_THE_DOOR, default)
    for name, outcome in overrides.items():
        row[by_name[name]] = outcome
    return row


def _allow(*principals: Principal, otherwise: Outcome) -> dict[Principal, Outcome]:
    row = dict.fromkeys(_PAST_THE_DOOR, otherwise)
    row.update(dict.fromkeys(principals, A))
    return row


#: What each principal past the door gets from each class. The member
#: organisation ("member") filed every submission the routes address; "peer" is
#: another member of the same circle. ISAC staff are not members of that circle.
EXPECTED: Mapping[RouteClass, Mapping[Principal, Outcome]] = {
    RouteClass.LISTING: _row(A),
    RouteClass.FILING: _row(A),
    RouteClass.OWN_SETTINGS: _row(A),
    RouteClass.HEALTH: _row(A),
    RouteClass.CIRCLE_CONTENT: _allow(*_MEMBER, P.PEER_MACHINE, otherwise=N),
    RouteClass.SUBMISSION_RECORD: _allow(*_MEMBER, P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N),
    RouteClass.VULNERABILITY_EXPORT: _allow(
        *_MEMBER, P.PEER_MACHINE, P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N
    ),
    RouteClass.TELEMETRY: _allow(*_MEMBER, otherwise=N),
    RouteClass.RECEIPT_RECORD: _allow(P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N),
    RouteClass.FIRST_PASS: _allow(P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N),
    RouteClass.PRIORITY: {
        **_allow(P.ISAC_EDITOR, otherwise=N),
        **dict.fromkeys(_MEMBER, F),
        P.ISAC_ANALYST: F,
    },
    RouteClass.BULK_VALIDATE: _allow(P.ISAC_EDITOR, otherwise=F),
    RouteClass.ASSIGN: {
        **_allow(P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N),
        **dict.fromkeys(_MEMBER, F),
    },
    RouteClass.READINESS: _allow(
        *_MEMBER, P.PEER_MACHINE, P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N
    ),
    RouteClass.EVIDENCE_PACK: _allow(*_MEMBER, P.PEER_MACHINE, otherwise=N),
    RouteClass.AUDIT_READ: _allow(otherwise=F),
    RouteClass.VULNERABILITY_PAGE: {
        **_allow(*_MEMBER, P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N),
        **dict.fromkeys(CERTIFICATE_ONLY, S),
    },
    RouteClass.DRAFT_EDIT: {
        **_allow(*_MEMBER, otherwise=N),
        P.ISAC_ANALYST: F,
        P.ISAC_EDITOR: F,
    },
    RouteClass.WITHDRAW: {
        **_allow(*_MEMBER, P.ISAC_EDITOR, otherwise=N),
        P.ISAC_ANALYST: F,
    },
    # The route acknowledges the member's own submission: refused to the
    # member itself (only ISAC staff may acknowledge their own), allowed to the
    # peer that received it.
    RouteClass.RECEIPT: {**_allow(P.PEER_MACHINE, otherwise=N), **dict.fromkeys(_MEMBER, F)},
    RouteClass.EDITORIAL: {
        **_allow(P.ISAC_EDITOR, otherwise=N),
        **dict.fromkeys(_MEMBER, F),
        P.ISAC_ANALYST: F,
    },
    RouteClass.REVIEW_QUEUE: {
        **_allow(P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N),
        **dict.fromkeys(CERTIFICATE_ONLY, S),
    },
    RouteClass.MEMBERSHIP: _allow(P.ISAC_MEMBERSHIP, otherwise=F),
    RouteClass.PEOPLE: _allow(P.MEMBER_ORG_ADMIN, P.ISAC_MEMBERSHIP, otherwise=N),
    RouteClass.QUARANTINE: _allow(P.ISAC_MEMBERSHIP, P.ISAC_EDITOR, P.SYSTEM_ADMIN, otherwise=F),
    RouteClass.RECONNECT: _allow(P.ISAC_MEMBERSHIP, P.ISAC_EDITOR, otherwise=F),
    RouteClass.CERTIFICATE_REVOKE: _allow(P.ISAC_MEMBERSHIP, otherwise=N),
    RouteClass.CIRCLE_CREATE: _allow(P.ISAC_EDITOR, otherwise=F),
    RouteClass.SECTOR_EVENT: _allow(P.ISAC_EDITOR, otherwise=F),
    RouteClass.CIRCLE_SCREENS: {
        **_allow(P.ISAC_EDITOR, P.ISAC_MEMBERSHIP, otherwise=F),
        **dict.fromkeys(CERTIFICATE_ONLY, S),
    },
    RouteClass.PAUSE: _allow(P.ISAC_EDITOR, P.SYSTEM_ADMIN, otherwise=F),
    RouteClass.RESUME: _allow(P.ISAC_EDITOR, otherwise=F),
    RouteClass.VENDOR_SIGNAL: _allow(otherwise=F),
    RouteClass.BACKSTOP_READ: _allow(P.ISAC_EDITOR, P.SYSTEM_ADMIN, otherwise=F),
    RouteClass.BACKSTOP_SET: _allow(P.SYSTEM_ADMIN, otherwise=F),
    RouteClass.AUDIT_STREAM_MODE: _allow(P.SYSTEM_ADMIN, otherwise=F),
    RouteClass.STATUS_PAGE: {
        **_allow(P.SYSTEM_ADMIN, P.ISAC_MEMBERSHIP, otherwise=F),
        **dict.fromkeys(CERTIFICATE_ONLY, S),
    },
    # The world's object is the member's AMBER finding in the circle, which the
    # ISAC is not a member of; its reviewers see the workflow record, not the
    # content, so they 404 here as on the circle's TAXII content.
    RouteClass.CONTENT_RESPONSE: _allow(*_MEMBER, P.PEER_MACHINE, otherwise=N),
    # The member wrote the posture and made the TAXII request.
    RouteClass.OWN_RECORD: _allow(*_MEMBER, otherwise=N),
    RouteClass.POSTURE_SUMMARY: _allow(P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N),
    RouteClass.ISAC_RECORDS: _allow(P.AUTOMATION_MACHINE, otherwise=N),
    # The member contributes to the circle; the peer only reads it.
    RouteClass.TAXII_INBOX: {**_allow(*_MEMBER, otherwise=N), P.PEER_MACHINE: F},
    RouteClass.POST_MODERATION: _allow(P.ISAC_EDITOR, otherwise=F),
    RouteClass.INBOX_SWITCH: _allow(P.ISAC_EDITOR, otherwise=F),
    RouteClass.PROXY_FILING: _allow(P.ISAC_EDITOR, otherwise=F),
    # A person at the member confirms; its machine certificate may not, or a
    # collector confirming whatever arrives would close the window unread.
    RouteClass.PROXY_CONFIRM: {
        **_allow(P.MEMBER_ANALYST, P.MEMBER_ORG_ADMIN, otherwise=N),
        P.MEMBER_MACHINE: F,
        P.ISAC_ANALYST: F,
        P.ISAC_EDITOR: F,
    },
    # The automation's webhooks (telemetry on its own filings, not the ISAC's
    # detection alerts) are an option an instance switches on, off by default;
    # this matrix runs with it off. On, it registers like any machine
    # certificate (unit/test_webhooks.py).
    # Text documents (Phase I). Writing needs a person, checked before the
    # document is looked up, so a certificate alone is 403 whichever it names.
    RouteClass.DOCUMENT_CREATE: {
        **_allow(
            P.MEMBER_ANALYST,
            P.MEMBER_ORG_ADMIN,
            P.ISAC_ANALYST,
            P.ISAC_EDITOR,
            P.ISAC_MEMBERSHIP,
            P.SYSTEM_ADMIN,
            otherwise=F,
        ),
    },
    # The member firm holds edit and the peer view; the ISAC holds nothing.
    RouteClass.DOCUMENT_READ: _allow(*_MEMBER, P.PEER_MACHINE, otherwise=N),
    RouteClass.DOCUMENT_COMMENT: {
        **_allow(P.MEMBER_ANALYST, P.MEMBER_ORG_ADMIN, otherwise=N),
        **dict.fromkeys(CERTIFICATE_ONLY, F),
    },
    RouteClass.DOCUMENT_EDIT: {
        **_allow(P.MEMBER_ANALYST, P.MEMBER_ORG_ADMIN, otherwise=N),
        **dict.fromkeys(CERTIFICATE_ONLY, F),
    },
    RouteClass.DOCUMENT_SHARE: {
        **_allow(P.MEMBER_ANALYST, P.MEMBER_ORG_ADMIN, otherwise=N),
        **dict.fromkeys(CERTIFICATE_ONLY, F),
    },
    RouteClass.DOCUMENT_FINISH: {
        **_allow(P.MEMBER_ANALYST, P.MEMBER_ORG_ADMIN, otherwise=N),
        **dict.fromkeys(CERTIFICATE_ONLY, F),
    },
    # The report is submitted and not yet distributed: the reviewers who
    # validate it read the body, and so does the firm that still holds it.
    RouteClass.DOCUMENT_ARTIFACT: _allow(*_MEMBER, P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N),
    # A member firm's own org admin; at the ISAC the role grants nothing.
    RouteClass.SHARING_CODE: _allow(P.MEMBER_ORG_ADMIN, otherwise=F),
    # Proposals (SF-103): the peer proposes on the member's object, which the
    # ISAC's reviewers read too. The owner versions its own, so it is refused
    # filing one; whoever cannot read the object is told nothing exists.
    RouteClass.PROPOSAL_FILE: {
        **_allow(P.PEER_MACHINE, P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N),
        **dict.fromkeys(_MEMBER, F),
    },
    RouteClass.PROPOSAL_READ: _allow(
        *_MEMBER, P.PEER_MACHINE, P.ISAC_ANALYST, P.ISAC_EDITOR, otherwise=N
    ),
    RouteClass.PROPOSAL_DECIDE: {
        **_allow(*_MEMBER, otherwise=N),
        P.PEER_MACHINE: F,
        P.ISAC_ANALYST: F,
        P.ISAC_EDITOR: F,
    },
    RouteClass.PROPOSAL_WITHDRAW: {
        **_allow(P.PEER_MACHINE, otherwise=N),
        **dict.fromkeys(_MEMBER, F),
        P.ISAC_ANALYST: F,
        P.ISAC_EDITOR: F,
    },
    RouteClass.WEBHOOK_REGISTER: _allow(
        P.MEMBER_MACHINE,
        P.MEMBER_ORG_ADMIN,
        P.PEER_MACHINE,
        P.SYSTEM_ADMIN,
        otherwise=F,
    ),
    RouteClass.WEBHOOK_DELETE: {
        **_allow(P.MEMBER_MACHINE, P.MEMBER_ORG_ADMIN, otherwise=F),
        P.PEER_MACHINE: N,
        P.AUTOMATION_MACHINE: N,
        P.SYSTEM_ADMIN: N,
    },
}

#: Signing in and out answers every caller alike: the form renders, a wrong
#: password is refused, and signing out lands on the sign-in page.
SIGN_IN_ROUTES: Mapping[tuple[str, str], Outcome] = {
    ("/portal/login", "GET"): A,
    ("/portal/login", "POST"): F,
    # Enrolment is sign-in's sibling: the form for anyone, and a post without
    # the form's own CSRF cookie refused before any code is looked at.
    ("/portal/enrol", "GET"): A,
    ("/portal/enrol", "POST"): F,
    ("/portal/logout", "POST"): S,
}


#: Signing in through the IdP, on the instance where member SSO is on: the start
#: redirects to the IdP; a callback this browser did not start is refused. On
#: the suite's instance, where it is off, both are absent (404) for everyone.
SSO_SIGN_IN_ROUTES: Mapping[tuple[str, str], Outcome] = {
    ("/portal/sso/login", "GET"): A,
    ("/portal/sso/callback", "GET"): F,
}


def _outside_the_table(principal: Principal, route: RouteCase) -> Outcome | None:
    """The classes whose answer is the same rule for every caller, not a table row."""
    if route.route_class is RouteClass.SIGN_IN:
        if principal is P.SSO_MEMBER and route.key == ("/portal/logout", "POST"):
            # Signed out onto a page that links back to the IdP: a redirect to
            # /portal/login would land on nginx's 404 on the public listener.
            return A
        return SIGN_IN_ROUTES[route.key]
    if route.route_class is RouteClass.HEALTH:
        return A
    if route.route_class is RouteClass.SSO_SIGN_IN:
        return SSO_SIGN_IN_ROUTES[route.key] if principal is P.SSO_MEMBER else N
    if route.route_class is RouteClass.DIRECTORY_SCIM:
        # Only the directory's bearer token opens it, and no principal here
        # holds one; configured (the SSO instance) or not, the answer is 401.
        return U
    return None


def expected(principal: Principal, route: RouteCase) -> Outcome:
    """The answer ``principal`` must get from ``route``."""
    fixed = _outside_the_table(principal, route)
    if fixed is not None:
        return fixed
    derived = _DERIVED_ROWS.get(principal)
    if derived is not None:
        return derived(route)
    if principal in REFUSED_AT_THE_DOOR:
        return S if route.is_portal else U
    if route.is_portal and principal in CERTIFICATE_ONLY:
        return S
    return EXPECTED[route.route_class][principal]


#: An auditor's session passes the door and holds nothing but the audit read.
AUDITORS: frozenset[Principal] = frozenset({P.ISAC_AUDITOR, P.MEMBER_AUDITOR})


def _auditor(route: RouteCase) -> Outcome:
    """An auditor, at the ISAC or a member: the audit read, and 403 at every other door.

    Refused by ``auth.deps`` and the portal's session before any route runs,
    so nothing reaches a handler that reads the firm's records by organisation
    (its own submissions, postures, the OpenVEX export) -- which ``is_active``
    alone did not close, and the first run of this row found.
    """
    return A if route.route_class is RouteClass.AUDIT_READ else F


def _sso_member(route: RouteCase) -> Outcome:
    """A member's analyst over SSO: the analyst's portal row, and nothing on the machine surface.

    The token is no machine credential -- the API and TAXII refuse it as a
    bearer -- and on the portal it is worth exactly what the same person's
    certificate-bound session is, for content within its ceiling (the world's
    content is AMBER and unembargoed where these routes read it).
    """
    if not route.is_portal:
        return U
    return EXPECTED[route.route_class][P.MEMBER_ANALYST]


def observed(response: Response) -> Outcome | str:
    """Classify a response. Anything unclassifiable is returned as text and fails.

    A 400 or 422 is *not* counted as allowed: request validation runs before a
    handler's policy check, so a malformed body would let a refused caller pass
    as permitted. Every request the matrix sends is valid for an allowed caller.
    """
    status = response.status_code
    location = response.headers.get("location", "")
    refusals = {401: U, 403: F, 404: N}
    if status in refusals:
        return refusals[status]
    if 300 <= status < 400:
        return S if location.startswith("/portal/login") else A
    if status < 300:
        return A
    return f"HTTP {status}: {response.text[:120]}"


# ---------------------------------------------------------------------------
# Guards: the table covers the application, and nothing in it is vacuous
# ---------------------------------------------------------------------------
def test_every_walked_route_is_in_exactly_one_class(app):
    walked = set(walk_routes(app.routes))
    declared = [route.key for route in ROUTES]
    duplicated = sorted({key for key in declared if declared.count(key) > 1})
    assert not duplicated, f"routes classified twice: {duplicated}"
    assert walked - set(declared) == set(), (
        f"routes with no class -- classify them: {sorted(walked - set(declared))}"
    )
    assert set(declared) - walked == set(), (
        f"classified routes that do not exist: {sorted(set(declared) - walked)}"
    )


def test_no_class_is_empty():
    used = {route.route_class for route in ROUTES}
    assert set(RouteClass) - used == set()


def test_each_surface_keeps_its_floor(app):
    """A floor per surface, so one surface vanishing cannot hide behind another."""
    walked = set(walk_routes(app.routes))
    for prefix, minimum in SURFACE_FLOORS.items():
        found = sum(1 for route in ROUTES if route.template.startswith(prefix))
        assert found >= minimum, f"{prefix}: {found} classified routes, floor {minimum}"
        assert sum(1 for path, _method in walked if path.startswith(prefix)) >= minimum


def test_every_cell_is_declared():
    for route_class in RouteClass:
        if route_class in (
            RouteClass.SIGN_IN,
            RouteClass.HEALTH,
            RouteClass.SSO_SIGN_IN,
            RouteClass.DIRECTORY_SCIM,
        ):
            continue
        assert set(EXPECTED[route_class]) == set(_PAST_THE_DOOR), route_class


def test_no_cell_claims_what_the_surface_rule_overrides():
    """A portal-only class's cell for a certificate-only caller says "sign in".

    The portal needs a person, so those callers are redirected whatever the
    class; any other value in the table would be a claim nothing asserts.
    """
    for route_class, row in EXPECTED.items():
        if all(route.is_portal for route in ROUTES if route.route_class is route_class):
            for principal in CERTIFICATE_ONLY:
                assert row[principal] is S, (route_class, principal)


def test_planned_principals_are_not_faked():
    """Each planned principal arrives with its phase; none is a member of the table yet."""
    names = {principal.value for principal in Principal}
    assert not names & set(PLANNED_PRINCIPALS)


# ---------------------------------------------------------------------------
# The matrix
# ---------------------------------------------------------------------------
def _in_safe_order(routes: tuple[RouteCase, ...]) -> list[RouteCase]:
    """Declaration order, except signing out last: it ends the session.

    Declaration order matters once: an acknowledgment needs a server-written
    retrieval receipt, so the circle-content reads come before ``receipt``.
    A recipient that never retrieved is refused, which is the gate working.
    """
    return sorted(routes, key=lambda route: route.key == ("/portal/logout", "POST"))


async def _call(http: AsyncClient, route: RouteCase, world: Any, credentials: Any) -> Response:
    path, body = route.build(world)
    if route.content_type is not None:
        headers = {**credentials.api_headers, "content-type": route.content_type}
        return await http.request(route.method, path, content=json.dumps(body), headers=headers)
    if not route.is_portal:
        return await http.request(route.method, path, json=body, headers=credentials.api_headers)
    if route.method == "GET":
        return await http.get(path, headers=credentials.portal_headers)
    form = {**(body or {}), "csrf_token": credentials.csrf_token}
    return await http.request(route.method, path, data=form, headers=credentials.portal_headers)


@pytest.mark.requirement("NFR-S1", "NFR-S2")
@pytest.mark.parametrize("principal", list(Principal), ids=lambda p: p.name.lower())
async def test_each_principal_gets_exactly_its_row(
    principal, app, factories, settings, safe_database_role
):
    world, credentials = await build_world(factories)
    mine = credentials[principal]
    # The SSO principal needs an instance with member SSO configured; everyone
    # else runs against the suite's, where it is off.
    application = create_app(sso_settings(settings)) if principal is P.SSO_MEMBER else app
    application.state.oidc_http = FakeIdp().client()

    transport = ASGITransport(app=application, client=("127.0.0.1", 0))
    wrong: list[str] = []
    async with AsyncClient(
        transport=transport,
        base_url="https://aivs.test",
        follow_redirects=False,
        cookies=mine.cookies,
    ) as http:
        for route in _in_safe_order(ROUTES):
            response = await _call(http, route, world, mine)
            want, got = expected(principal, route), observed(response)
            if got != want:
                wrong.append(
                    f"{route.route_class} / {route.method} {route.template}: "
                    f"expected {want}, got {got}"
                )

    assert not wrong, f"{principal} does not get its row:\n  " + "\n  ".join(wrong)


# ---------------------------------------------------------------------------
# The documented table is this table
# ---------------------------------------------------------------------------
_AUTHZ_DOC = Path(__file__).resolve().parents[4] / "docs" / "authz-model.md"

#: The documented table's columns, in order.
_DOC_COLUMNS: tuple[Principal, ...] = (
    P.MEMBER_MACHINE,
    P.MEMBER_ANALYST,
    P.MEMBER_ORG_ADMIN,
    P.PEER_MACHINE,
    P.ADMIN_CERTIFICATE,
    P.AUTOMATION_MACHINE,
    P.ISAC_ANALYST,
    P.ISAC_EDITOR,
    P.ISAC_MEMBERSHIP,
    P.SYSTEM_ADMIN,
)
_DOC_CELLS: Mapping[str, Outcome] = {"✓": A, "sign in": S, "401": U, "403": F, "404": N}


def _documented_rows() -> dict[str, tuple[Outcome, ...]]:
    rows: dict[str, tuple[Outcome, ...]] = {}
    for line in _AUTHZ_DOC.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != len(_DOC_COLUMNS) + 1 or cells[1] not in _DOC_CELLS:
            continue
        label = cells[0].removesuffix(" (portal)")
        rows[label] = tuple(_DOC_CELLS[cell] for cell in cells[1:])
    return rows


def test_the_documented_table_is_the_asserted_one():
    """``docs/authz-model.md`` states this matrix; the two must not drift.

    They did: the documented ``receipt`` and ``webhook delete`` rows still
    showed cells the matrix had changed, and two classes were missing, so a
    member's counsel reading the doc got a policy the server no longer had.
    """
    documented = _documented_rows()
    asserted = {
        str(route_class): tuple(EXPECTED[route_class][principal] for principal in _DOC_COLUMNS)
        for route_class in EXPECTED
    }
    assert documented == asserted


#: Principals whose row is derived from a rule rather than listed in EXPECTED.
_DERIVED_ROWS: Mapping[Principal, Callable[[RouteCase], Outcome]] = {
    P.SSO_MEMBER: _sso_member,
    P.ISAC_AUDITOR: _auditor,
    P.MEMBER_AUDITOR: _auditor,
}
