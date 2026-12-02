"""Shared vocabulary for AIVS.

Every enum here is a wire contract: the values are persisted in PostgreSQL enum
types, serialised into JSON APIs, and consumed by member firms' clients. Adding
a member is a compatible change; renaming or removing one is not, and requires a
migration plus a schema version bump.

``StrEnum`` is used throughout so that values compare and serialise as their
plain string form without callers reaching for ``.value`` -- which in practice is
where mismatches between the database, the API, and the tests creep in.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final

__all__ = [
    "ACCEPTED_DISCOVERY_SCOPES",
    "CONTRIBUTING_BY_DEFAULT_ORG_TYPES",
    "DOCUMENT_TRANSITIONS",
    "EDITABLE_SUBMISSION_STATES",
    "OPEN_DOCUMENT_STATES",
    "SUBMISSION_TRANSITIONS",
    "TERMINAL_SUBMISSION_STATES",
    "THIRD_PARTY_DISCOVERY_SCOPES",
    "TLP",
    "TLP_RESTRICTIVENESS",
    "VISIBLE_SUBMISSION_STATES",
    "AIDiscoveryMethod",
    "AckType",
    "AckVia",
    "CVEStatus",
    "CertStatus",
    "CircleRole",
    "DiscoveryScope",
    "DocumentPermission",
    "DocumentState",
    "EmbargoPolicy",
    "EmbargoStatus",
    "GrantPrincipal",
    "MailDomainChangeKind",
    "MailDomainChangeStatus",
    "NotificationCadence",
    "OperatorRole",
    "OrgStatus",
    "OrgType",
    "PostureStatus",
    "ProposalOutcome",
    "ReadingDepth",
    "SsvcPriority",
    "SubmissionKind",
    "SubmissionLane",
    "SubmissionSource",
    "SubmissionState",
    "TriageDisposition",
    "VexJustification",
    "default_circle_role",
    "is_transition_allowed",
    "tlp_at_least_as_restrictive",
]


class OrgType(StrEnum):
    """Classification of a member organisation.

    ``ADMIN`` is the hosting ISAC's own operations org: the tenant operator, not
    a sharing participant.
    """

    GSIB = "gsib"
    SECTION9 = "section9"
    CRIT_INFRA = "crit_infra"
    ADMIN = "admin"
    #: Contributes defence content about its own products. No special tier:
    #: access like any organisation's, and vendor groups are circles an editor
    #: names explicitly.
    VENDOR = "vendor"
    #: An individual or academic researcher, under terms of contribution rather
    #: than the membership agreement. Contributes; never reads a circle.
    RESEARCHER = "researcher"
    #: A machine identity of the ISAC's own, such as the KEV enrichment script.
    #: Files submissions like anyone, which an editor reviews; never a reader.
    AUTOMATION = "automation"
    #: A government partner. Added to a circle only by name, never by a rule,
    #: and receipts naming one are a disclosure question before an enrolment.
    GOVERNMENT = "government"


class MailDomainChangeKind(StrEnum):
    """What a change to a member's mail domains proposes (Q44)."""

    ADD = "add"
    REMOVE = "remove"


class MailDomainChangeStatus(StrEnum):
    """Where a proposed change to a member's mail domains stands (Q44).

    ``PENDING`` waits for membership staff. ``CONFLICT`` is an addition the
    source claims for more than one member: nobody may approve it, and it
    clears only when the source stops claiming the domain twice. ``APPROVED``
    and ``REJECTED`` are staff decisions; ``WITHDRAWN`` means the source
    stopped asking before anyone decided.
    """

    PENDING = "pending"
    CONFLICT = "conflict"
    APPROVED = "approved"
    REJECTED = "rejected"
    WITHDRAWN = "withdrawn"


class OrgStatus(StrEnum):
    """Whether an organisation may transact. Only ``ACTIVE`` may.

    ``QUARANTINED`` is an incident pause: the organisation (or the ISAC, on its
    behalf) has cut it off because its credentials may be compromised. Every
    certificate and session is revoked; its memberships are untouched, because
    quarantine protects the member and the community, it does not change what
    the member is entitled to.

    ``OFFBOARDED`` is the end: the organisation has left the ISAC. It is
    terminal -- nothing writes another status over it -- because offboarding
    deletes what a member keeps operationally and pseudonymises its people,
    and a reactivated organisation would come back without either.
    """

    PENDING = "pending"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    QUARANTINED = "quarantined"
    OFFBOARDED = "offboarded"


class QuarantineBacklog(StrEnum):
    """On reconnection, what happens to content shared during the quarantine."""

    #: Delivered: the default. The member was protected, not penalised, and its
    #: paging cursor resumes where it stopped.
    DELIVER = "deliver"
    #: Not delivered: membership resumes from now, as a new interval. For an
    #: incident whose nature means the gap must not reach the member.
    NEW_INTERVAL = "new_interval"


#: Organisation types a circle's membership *rule* may admit automatically.
#:
#: A rule makes enrolment an access grant, so it is limited to the sector
#: member types whose eligibility the ISAC decides at enrolment. Never the ISAC's
#: own organisation (which reads by joining visibly, like anyone), and -- as the
#: plan adds them -- never vendors, researchers, government bodies, service
#: providers or automation identities: each of those is admitted to a circle by
#: a deliberate, named act or not at all. Enforced by the request model both
#: surfaces use, a database check, and reconciliation itself.
RULE_ELIGIBLE_ORG_TYPES: frozenset[OrgType] = frozenset(
    {OrgType.GSIB, OrgType.SECTION9, OrgType.CRIT_INFRA}
)

#: Organisation types that may be a circle member at all, by rule or by name
#: (pinned by ``aivs-server/tests/unit/test_contributor_types.py``; there is no
#: requirement row). Membership is how content is *read*: researchers and automation
#: contribute and never read, and a type that is not here cannot be added by
#: any path. Vendors and government may be added by name only; they are not in
#: RULE_ELIGIBLE_ORG_TYPES. The hosting ISAC's own organisation stays eligible,
#: as it always has been, for the circles it reads by membership.
CIRCLE_ELIGIBLE_ORG_TYPES: frozenset[OrgType] = RULE_ELIGIBLE_ORG_TYPES | frozenset(
    {OrgType.ADMIN, OrgType.VENDOR, OrgType.GOVERNMENT}
)

#: Organisation types that contribute to every circle they read unless an
#: operator names another role: the sector members. A circle reader that could
#: not contribute was the commonest reason nothing was shared, and the fast lane
#: publishes only where the member contributes. A vendor or a government body
#: reads unless named a contributor, because what it posts reaches the firms it
#: supplies or supervises; the ISAC's own organisation contributes through
#: review, never by circle role.
CONTRIBUTING_BY_DEFAULT_ORG_TYPES: frozenset[OrgType] = RULE_ELIGIBLE_ORG_TYPES


class OperatorRole(StrEnum):
    """A role a human operator holds. An operator may hold several.

    Two families. Within a member organisation, ``ANALYST`` and ``ORG_ADMIN``.
    At the hosting ISAC, four roles that are deliberately *not* ordered, because
    the point of splitting them is that holding one does not imply another:

    * ``ISAC_ANALYST`` -- the review queue and every submission's record; drafts,
      assigns, proposes. Never validates, distributes or reveals.
    * ``ISAC_EDITOR`` -- the editorial verbs: validate, distribute, embargo,
      reveal an anonymous submitter, create circles and set their floors.
    * ``ISAC_MEMBERSHIP`` -- enrolment, activation, suspension, quarantine,
      circle rosters, certificates. Reads organisations and counts; never
      content.
    * ``SYSTEM_ADMIN`` -- runs the instance: operators and settings. Lost the
      editorial verbs it used to hold.

    And ``AUDITOR``, at either: reads the audit trail and receipts -- the whole
    instance's at the ISAC, its own organisation's at a member -- and nothing
    else, never content. Held alone and only until
    ``operators.role_expires_at``: an auditor is engaged for a review, and an
    auditor who also holds the roles under review is auditing itself.

    A small ISAC gives one person several of these; a larger one keeps them
    apart. That is the ISAC's decision, made when it assigns roles. Every one
    of them requires a human session -- see ``auth.policy``, the only place a
    role is interpreted.
    """

    ANALYST = "analyst"
    ORG_ADMIN = "org_admin"
    SYSTEM_ADMIN = "system_admin"
    ISAC_ANALYST = "isac_analyst"
    ISAC_EDITOR = "isac_editor"
    ISAC_MEMBERSHIP = "isac_membership"
    AUDITOR = "auditor"


class CertStatus(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"


class CircleRole(StrEnum):
    """An organisation's role within one sharing circle.

    ``MEMBER`` may read; ``CONTRIBUTOR`` may also submit. Which one an
    organisation joins with, when nobody names a role, is
    :func:`default_circle_role`.

    ``CIRCLE_ADMIN`` **no longer administers anything**, and the name is kept
    only because removing a value from a PostgreSQL enum is disruptive out of
    proportion to the tidiness. It currently confers exactly what
    ``CONTRIBUTOR`` does. Admitting an organisation to a circle is the hosting
    ISAC's alone -- see ``auth.policy.can_administer_circle`` for why -- and the
    value is reserved against that decision being revisited rather than
    describing a capability the system grants today. Prefer ``CONTRIBUTOR``
    unless you are deliberately marking a firm for a future delegation model.
    """

    MEMBER = "member"
    CONTRIBUTOR = "contributor"
    CIRCLE_ADMIN = "circle_admin"


class SubmissionState(StrEnum):
    DRAFT = "draft"
    SUBMITTED = "submitted"
    #: Sent back to the submitter by the first pass, with what to change
    #: (Phase O). Editable again, like a draft; resubmitting goes to review.
    RETURNED = "returned"
    VALIDATED = "validated"
    DISTRIBUTED = "distributed"
    SUPERSEDED = "superseded"
    WITHDRAWN = "withdrawn"


class TriageDisposition(StrEnum):
    """What the first pass did with a submission it read (Phase O).

    A recommendation and a route, never a decision about members: only an
    ISAC editor validates or distributes.
    """

    #: To the review queue, with any findings attached.
    READY_FOR_REVIEW = "ready_for_review"
    #: Back to the submitter, with what to change.
    NEEDS_CHANGES = "needs_changes"


class DocumentState(StrEnum):
    """Where a text document is in its life (Phase I).

    A document is a directed share: its owner names who may read or edit it
    while it is a ``draft`` or ``in_review``. ``finished`` ends the document
    surface -- the body is then published through the ordinary pipeline as a
    report, and non-owner grants close. ``archived`` keeps it, read-only.
    """

    DRAFT = "draft"
    IN_REVIEW = "in_review"
    FINISHED = "finished"
    ARCHIVED = "archived"


class DocumentPermission(StrEnum):
    """What a grant lets its principal do with a document."""

    VIEW = "view"
    EDIT = "edit"


class GrantPrincipal(StrEnum):
    """Who a document grant names: an organisation, or one person in one."""

    ORGANIZATION = "organization"
    OPERATOR = "operator"


class TLP(StrEnum):
    """Traffic Light Protocol 2.0 designations."""

    CLEAR = "clear"
    GREEN = "green"
    AMBER = "amber"
    AMBER_STRICT = "amber_strict"
    RED = "red"


class DiscoveryScope(StrEnum):
    """What the submitter's relationship to the affected system is.

    This is the control that keeps AIVS clear of the coordinated-disclosure
    consent problem. Three scopes describe a finder's own finding: in its own
    products, its own estate, or an AI system generally. The other two are
    contributions about a vulnerability somebody else owns, and are legal only
    by the *target's* current state, checked against the ISAC's canonical
    vulnerability (``services.disclosure``):

    - ``DISCLOSED_THIRD_PARTY``: defence intelligence on a vulnerability that is
      already public.
    - ``COORDINATED_DISCLOSURE``: a pre-disclosure finding whose vendor is a
      party to the case, or that a CERT coordination case covers.

    Neither may be decided from the submitter's own bundle; that would be
    checking the property against the request that asserts it.
    """

    OWN_PRODUCT = "own_product"
    OWN_ESTATE = "own_estate"
    AI_SYSTEM = "ai_system"
    DISCLOSED_THIRD_PARTY = "disclosed_third_party"
    COORDINATED_DISCLOSURE = "coordinated_disclosure"


#: The scopes that describe a finder's own finding: the only ones a
#: vulnerability's own extension body may declare, and the ones that need no
#: target. A third-party contribution carries no vulnerability of its own; it
#: references the ISAC's canonical one.
ACCEPTED_DISCOVERY_SCOPES: Final[frozenset[DiscoveryScope]] = frozenset(
    {DiscoveryScope.OWN_PRODUCT, DiscoveryScope.OWN_ESTATE, DiscoveryScope.AI_SYSTEM}
)

#: Contributions about another party's vulnerability, legal only by the
#: canonical target's current state (``services.disclosure``).
THIRD_PARTY_DISCOVERY_SCOPES: Final[frozenset[DiscoveryScope]] = frozenset(
    {DiscoveryScope.DISCLOSED_THIRD_PARTY, DiscoveryScope.COORDINATED_DISCLOSURE}
)


class SubmissionSource(StrEnum):
    """Who filed a submission, derived from the principal, never declared.

    ``SYSTEM`` is an automation organisation's filing, such as the KEV
    enrichment script. A consequential change it carries needs an editor's
    explicit acknowledgement at validate (SF-6). Anything the submission says
    about its own origin -- a provenance claim, an identity's class -- is the
    submitter's statement and decides nothing.
    """

    MEMBER = "member"
    SYSTEM = "system"


class SubmissionLane(StrEnum):
    """How a submission reached members (Phase E, "making members share").

    ``REVIEW`` is the ordinary path: an ISAC editor validates and distributes.
    ``FAST`` is a one-click structural contribution -- no free text, on public
    content, from a person -- which the server validates and publishes at once.
    ``POST_MODERATED`` is a short contribution published on submit into a circle
    whose editor allows it, for an editor to revoke after the fact. Both
    non-review lanes count against one per-organisation hourly limit (SF-66).
    """

    REVIEW = "review"
    FAST = "fast"
    POST_MODERATED = "post_moderated"


class SubmissionKind(StrEnum):
    """What a submission carries (Phase I, slice I4; SF-103).

    ``CONTENT`` is STIX objects for members, through review. ``PROPOSAL`` is
    values another firm suggests for one object it can read: it stores no
    objects, is never submitted, validated or distributed, and is read only
    by its proposer, the object's owner and ISAC reviewers. The owner takes it
    up by filing its own new version (``services.proposals``).
    """

    CONTENT = "content"
    PROPOSAL = "proposal"


class ProposalOutcome(StrEnum):
    """Where a proposal stands. Every value but ``OPEN`` is final.

    ``ACCEPTED`` means the owner filed a draft new version carrying the
    proposed values; that draft is reviewed like any other filing.
    """

    OPEN = "open"
    ACCEPTED = "accepted"
    DECLINED = "declined"
    WITHDRAWN = "withdrawn"


class PostureStatus(StrEnum):
    """An organisation's VEX status for one vulnerability: CSAF VEX / OpenVEX verbatim.

    Private to the organisation (SF-70). The one-click records
    ``UNDER_INVESTIGATION``; nothing records ``AFFECTED`` for a member by default.
    """

    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"


class VexJustification(StrEnum):
    """Why a product is ``not_affected``: the OpenVEX / CSAF VEX vocabulary verbatim.

    Only a ``not_affected`` posture carries one; VEX gives no meaning to a
    justification on any other status.
    """

    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = (
        "vulnerable_code_cannot_be_controlled_by_adversary"
    )
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"


class EmbargoPolicy(StrEnum):
    TIMER = "timer"
    COORDINATED = "coordinated"
    MANUAL = "manual"


class EmbargoStatus(StrEnum):
    PENDING = "pending"
    RELEASED = "released"
    EXTENDED = "extended"
    LIFTED_EARLY = "lifted_early"


class AckType(StrEnum):
    """Depth of a member's engagement with a submission.

    ``RETRIEVED`` is written automatically by the server when a member's client
    actually pulls the object; the other two are explicit member assertions.
    Together these form the "we warned you, and here is when they collected it"
    record that makes AIVS defensible to a regulator.
    """

    RETRIEVED = "retrieved"
    ACKNOWLEDGED = "acknowledged"
    ACTIONED = "actioned"


class NotificationCadence(StrEnum):
    """How often an organisation is told that content became visible to it.

    ``IMMEDIATE`` is one notice per submission, as soon as it is visible, to
    each subscribed webhook. ``HOURLY`` and ``DAILY`` hold notices and send one
    digest per window, so a sector event updated twenty times in an afternoon
    is one message per window rather than twenty, and versions of one advisory
    are one line in it.
    """

    IMMEDIATE = "immediate"
    HOURLY = "hourly"
    DAILY = "daily"


class ReadingDepth(StrEnum):
    """How much of a vulnerability page to show: a rendering, never a grant.

    It selects how objects the reader may already see are presented, never
    which objects; that is why it may be stored per operator when nothing else
    about a reader is.
    """

    GUIDED = "guided"
    STANDARD = "standard"
    TECHNICAL = "technical"


class AckVia(StrEnum):
    TAXII = "taxii"
    API = "api"
    PORTAL = "portal"


class SsvcPriority(StrEnum):
    """CISA's SSVC decisions, the values of the CISA coordinator table verbatim.

    A submission's triage priority in the ISAC's review queue. The default is
    derived from the table (``services.priority``); an editor may set one, and
    that is what is stored. Lower case, as the CERT/CC data files spell them.
    """

    TRACK = "track"
    TRACK_STAR = "track*"
    ATTEND = "attend"
    ACT = "act"


class AIDiscoveryMethod(StrEnum):
    """How the AI system found the finding. Hyphenated to match STIX style."""

    SAST_HARNESS = "sast-harness"
    DAST = "dast"
    FUZZING = "fuzzing"
    EXPLOIT_CHAIN_SEARCH = "exploit-chain-search"
    MODEL_AUDIT = "model-audit"
    RED_TEAM = "red-team"
    MANUAL_REVIEW = "manual-review"
    OTHER = "other"


class CVEStatus(StrEnum):
    """Where the finding sits relative to public CVE issuance.

    AIVS exists to serve the ``PRE_CVE`` window; the later values let a
    submission stay useful as it progresses toward publication.
    """

    PRE_CVE = "pre-cve"
    REQUESTED = "requested"
    ASSIGNED = "assigned"
    PUBLISHED = "published"


# ---------------------------------------------------------------------------
# Submission state machine
#
# Declared here rather than in the server so that the server, the tests, the
# CLI, and the portal all agree on exactly one definition of a legal move.
# Anything not listed is forbidden; there is no implicit self-transition.
# ---------------------------------------------------------------------------
SUBMISSION_TRANSITIONS: Final[Mapping[SubmissionState, frozenset[SubmissionState]]] = (
    MappingProxyType(
        {
            SubmissionState.DRAFT: frozenset(
                {SubmissionState.SUBMITTED, SubmissionState.WITHDRAWN}
            ),
            SubmissionState.SUBMITTED: frozenset(
                {SubmissionState.VALIDATED, SubmissionState.RETURNED, SubmissionState.WITHDRAWN}
            ),
            # Only the first pass returns a submission, and only once per
            # content: resubmitted unchanged, it goes to review with its notes.
            SubmissionState.RETURNED: frozenset(
                {SubmissionState.SUBMITTED, SubmissionState.WITHDRAWN}
            ),
            SubmissionState.VALIDATED: frozenset(
                {SubmissionState.DISTRIBUTED, SubmissionState.WITHDRAWN}
            ),
            # Once distributed, a submission can never be un-distributed: members
            # already hold the content, so withdrawal would be a false promise.
            # It can only be replaced by a newer version.
            SubmissionState.DISTRIBUTED: frozenset({SubmissionState.SUPERSEDED}),
            SubmissionState.SUPERSEDED: frozenset(),
            SubmissionState.WITHDRAWN: frozenset(),
        }
    )
)

# ---------------------------------------------------------------------------
# Document state machine (Phase I)
# ---------------------------------------------------------------------------
DOCUMENT_TRANSITIONS: Final[Mapping[DocumentState, frozenset[DocumentState]]] = MappingProxyType(
    {
        DocumentState.DRAFT: frozenset({DocumentState.IN_REVIEW, DocumentState.ARCHIVED}),
        DocumentState.IN_REVIEW: frozenset(
            {DocumentState.DRAFT, DocumentState.FINISHED, DocumentState.ARCHIVED}
        ),
        # Finished is published; it can be archived, never reopened, since
        # members may hold the report it became.
        DocumentState.FINISHED: frozenset({DocumentState.ARCHIVED}),
        DocumentState.ARCHIVED: frozenset(),
    }
)

#: States in which a document's grants and body may still change.
OPEN_DOCUMENT_STATES: Final[frozenset[DocumentState]] = frozenset(
    {DocumentState.DRAFT, DocumentState.IN_REVIEW}
)

#: States in which the submitter may change the content: before the ISAC has
#: it, and when the ISAC has handed it back.
EDITABLE_SUBMISSION_STATES: Final[frozenset[SubmissionState]] = frozenset(
    {SubmissionState.DRAFT, SubmissionState.RETURNED}
)

TERMINAL_SUBMISSION_STATES: Final[frozenset[SubmissionState]] = frozenset(
    {SubmissionState.SUPERSEDED, SubmissionState.WITHDRAWN}
)

#: States in which a submission's objects may appear in a TAXII collection.
#: Superseded content stays readable -- members who pulled it need its history,
#: and removing it would silently break their ``added_after`` polling.
VISIBLE_SUBMISSION_STATES: Final[frozenset[SubmissionState]] = frozenset(
    {SubmissionState.DISTRIBUTED, SubmissionState.SUPERSEDED}
)

#: Higher means more restrictive. Used to check that a submission is never
#: distributed into a circle under a marking looser than the submitter chose.
TLP_RESTRICTIVENESS: Final[Mapping[TLP, int]] = MappingProxyType(
    {
        TLP.CLEAR: 0,
        TLP.GREEN: 1,
        TLP.AMBER: 2,
        TLP.AMBER_STRICT: 3,
        TLP.RED: 4,
    }
)


def default_circle_role(org_type: OrgType) -> CircleRole:
    """The role an organisation of ``org_type`` joins a circle with when none is named."""
    if org_type in CONTRIBUTING_BY_DEFAULT_ORG_TYPES:
        return CircleRole.CONTRIBUTOR
    return CircleRole.MEMBER


def is_transition_allowed(current: SubmissionState, target: SubmissionState) -> bool:
    """Return whether moving a submission from ``current`` to ``target`` is legal."""
    return target in SUBMISSION_TRANSITIONS[current]


def tlp_at_least_as_restrictive(candidate: TLP, floor: TLP) -> bool:
    """Return whether ``candidate`` is no looser than ``floor``."""
    return TLP_RESTRICTIVENESS[candidate] >= TLP_RESTRICTIVENESS[floor]
