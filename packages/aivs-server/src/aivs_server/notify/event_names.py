"""Every event a webhook can be sent, by name, in one place.

A webhook subscribes to events by name, and each sender checks the
subscription against its own name. With the names spread across the five
modules that send them, nothing could say which names exist, so registration
accepted any string: a typo made a webhook that never fired, and nobody was
told (T1's T17 audit). ``WEBHOOK_EVENTS`` is the list registration checks.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "EVENT_DETECTION_RAISED",
    "EVENT_DIGEST",
    "EVENT_FILED_ON_BEHALF",
    "EVENT_SUBMISSION_TELEMETRY",
    "EVENT_SUBMISSION_VISIBLE",
    "WEBHOOK_EVENTS",
]

#: The visibility event. Named for what happened to the *member*
#: ("this became visible to you") rather than for what the ISAC did
#: ("distributed"), because the two differ whenever an embargo is involved and
#: the member's view is the one the notification is about.
EVENT_SUBMISSION_VISIBLE: Final[str] = "submission.visible"
EVENT_DIGEST: Final[str] = "submission.digest"
EVENT_SUBMISSION_TELEMETRY: Final[str] = "submission.telemetry"
EVENT_FILED_ON_BEHALF: Final[str] = "submission.filed_on_behalf"
EVENT_DETECTION_RAISED: Final[str] = "detection.raised"

WEBHOOK_EVENTS: Final[frozenset[str]] = frozenset(
    {
        EVENT_SUBMISSION_VISIBLE,
        EVENT_DIGEST,
        EVENT_SUBMISSION_TELEMETRY,
        EVENT_FILED_ON_BEHALF,
        EVENT_DETECTION_RAISED,
    }
)
