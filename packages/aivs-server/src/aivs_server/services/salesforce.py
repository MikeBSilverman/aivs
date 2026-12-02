"""Read members' mail domains from the ISAC's Salesforce, hourly (Q44).

Read only: AIVS signs in as a read-only integration user and queries one
field of the Accounts membership staff linked to organisations. What it reads
is handed to ``services.mail_domain_changes``, which only *proposes*; nothing
read here is recorded until a person approves it.

Sign-in is the OAuth 2.0 JWT bearer flow: a short assertion signed with the
connected app's private key, so no password or refresh token is stored. The
token's ``instance_url`` must be the configured one, so a credential issued by
another Salesforce org (a sandbox, a mistyped login URL) reads nothing.

An Account that is not returned, or whose field holds anything that is not a
domain, is left out of the answer altogether: the sync then proposes nothing
for that organisation, rather than reading "unreadable" as "no domains" and
proposing to remove every one.
"""

from __future__ import annotations

import datetime as dt
import logging
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

import httpx
import jwt

from aivs_server.config import Settings
from aivs_server.services.mail_domains import MailDomainError, parse_mail_domain

__all__ = [
    "API_VERSION",
    "SalesforceError",
    "SalesforceLogin",
    "fetch_claimed_domains",
    "parse_domain_field",
]

logger = logging.getLogger(__name__)

#: The REST API version the query runs against. Pinned, so a Salesforce
#: release changes nothing here until this line does.
API_VERSION: Final[str] = "v61.0"
#: SOQL's own limit on a query's length is far above this; 200 ids keep one
#: query well under it and under URL limits on the way.
_ACCOUNTS_PER_QUERY: Final[int] = 200
#: How long the signed assertion is good for. Salesforce allows up to three
#: minutes; it is presented at once.
_ASSERTION_LIFETIME: Final[dt.timedelta] = dt.timedelta(minutes=3)
_ACCOUNT_ID: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9]{18}$")
_FIELD_NAME: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,79}$")
_SEPARATORS: Final[re.Pattern[str]] = re.compile(r"[,;\s]+")
_GRANT_TYPE: Final[str] = "urn:ietf:params:oauth:grant-type:jwt-bearer"


class SalesforceError(RuntimeError):
    """Salesforce could not be read as configured; the message says which step."""


@dataclass(frozen=True, slots=True)
class SalesforceLogin:
    """What the sync needs from settings, and nothing else."""

    instance_url: str
    login_url: str
    client_id: str
    username: str
    private_key: str
    domain_field: str
    timeout_seconds: float

    @classmethod
    def from_settings(cls, settings: Settings) -> SalesforceLogin | None:
        """``None`` unless the sync is named with everything it needs to sign in."""
        key = settings.salesforce_private_key
        if (
            settings.salesforce_instance_url is None
            or settings.salesforce_client_id is None
            or settings.salesforce_username is None
            or key is None
        ):
            return None
        return cls(
            instance_url=settings.salesforce_instance_url,
            login_url=settings.salesforce_login_url,
            client_id=settings.salesforce_client_id,
            username=settings.salesforce_username,
            private_key=key.get_secret_value(),
            domain_field=settings.salesforce_domain_field,
            timeout_seconds=settings.salesforce_timeout_seconds,
        )


# ---------------------------------------------------------------------------
# Reading the field
# ---------------------------------------------------------------------------
def parse_domain_field(text: str | None) -> frozenset[str] | None:
    """The domains a field lists, each in its stored form; ``None`` if any entry is
    not a domain. An empty field lists none."""
    entries = [entry for entry in _SEPARATORS.split(text or "") if entry]
    try:
        return frozenset(parse_mail_domain(entry) for entry in entries)
    except MailDomainError:
        return None


def _claims_by_account(
    records: Iterable[Mapping[str, Any]],
    accounts: Iterable[str],
    domain_field: str,
) -> dict[str, frozenset[str]]:
    """Each returned linked Account's domains, keyed by its id in upper case.

    Ids are compared without case: the 18-character form is unique that way,
    and staff may have typed it in either. Which organisation an Account
    belongs to is not decided here (``mail_domain_changes.record_domain_plan``).
    """
    linked = {account.upper() for account in accounts}
    claimed: dict[str, frozenset[str]] = {}
    for record in records:
        account = str(record.get("Id", "")).upper()
        if account not in linked:
            continue
        domains = _domains_of(record, domain_field)
        if domains is None:
            logger.warning(
                "salesforce account's domain field is missing or lists something that is "
                "not a domain; nothing proposed for it",
                extra={"salesforce_account": account},
            )
            continue
        claimed[account] = domains
    return claimed


def _domains_of(record: Mapping[str, Any], domain_field: str) -> frozenset[str] | None:
    """The record's domains, or ``None`` if its field is absent or unreadable.

    Absent is not empty: a field name configured in the wrong case, or one the
    integration user cannot read, comes back without the key, and reading that
    as "no domains" would propose removing every linked firm's domains.
    """
    by_name = {str(key).lower(): value for key, value in record.items()}
    if domain_field.lower() not in by_name:
        return None
    return parse_domain_field(by_name[domain_field.lower()])


# ---------------------------------------------------------------------------
# Talking to Salesforce
# ---------------------------------------------------------------------------
def _assertion(login: SalesforceLogin, now: dt.datetime) -> str:
    claims = {
        "iss": login.client_id,
        "sub": login.username,
        "aud": login.login_url,
        "exp": int((now + _ASSERTION_LIFETIME).timestamp()),
    }
    return jwt.encode(claims, login.private_key, algorithm="RS256")


async def _access_token(client: httpx.AsyncClient, login: SalesforceLogin, now: dt.datetime) -> str:
    response = await client.post(
        f"{login.login_url}/services/oauth2/token",
        data={"grant_type": _GRANT_TYPE, "assertion": _assertion(login, now)},
    )
    if response.status_code != httpx.codes.OK:
        # Salesforce's error body names the cause ("user hasn't approved this
        # consumer"); it carries no secret, and the operator needs it.
        reason = f"sign-in refused ({response.status_code}): {response.text[:200]}"
        raise SalesforceError(reason)
    body = response.json()
    if body.get("instance_url", "").rstrip("/") != login.instance_url:
        reason = "sign-in returned a different Salesforce org than salesforce_instance_url"
        raise SalesforceError(reason)
    token = body.get("access_token")
    if not isinstance(token, str):
        reason = "sign-in returned no access token"
        raise SalesforceError(reason)
    return token


def _soql(domain_field: str, account_ids: Sequence[str]) -> str:
    """The query, from values that cannot carry SOQL: both are checked to be
    letters, digits and underscores before they are written into it."""
    if not _FIELD_NAME.fullmatch(domain_field):
        reason = "salesforce_domain_field is not a field name"
        raise SalesforceError(reason)
    if not all(_ACCOUNT_ID.fullmatch(account) for account in account_ids):
        reason = "an Account id is not 18 letters or digits"
        raise SalesforceError(reason)
    quoted = ", ".join(f"'{account}'" for account in account_ids)
    # SOQL sent to Salesforce, not SQL to our database; both values were just
    # held to [A-Za-z0-9_], which can close no quote and start no clause.
    return f"SELECT Id, {domain_field} FROM Account WHERE Id IN ({quoted})"  # noqa: S608  # nosec B608


async def _query(
    client: httpx.AsyncClient, login: SalesforceLogin, token: str, soql: str
) -> list[Mapping[str, Any]]:
    """Every record the query returns, following Salesforce's paging on the same host."""
    headers = {"Authorization": f"Bearer {token}"}
    url = f"{login.instance_url}/services/data/{API_VERSION}/query"
    params: dict[str, str] | None = {"q": soql}
    records: list[Mapping[str, Any]] = []
    while True:
        response = await client.get(url, params=params, headers=headers)
        if response.status_code != httpx.codes.OK:
            reason = f"query refused ({response.status_code}): {response.text[:200]}"
            raise SalesforceError(reason)
        body = response.json()
        records.extend(body.get("records", []))
        following = body.get("nextRecordsUrl")
        if body.get("done", True) or not following:
            return records
        if not str(following).startswith(f"/services/data/{API_VERSION}/query/"):
            reason = "the next page is not a query page on this instance"
            raise SalesforceError(reason)
        url, params = f"{login.instance_url}{following}", None


def _chunks(items: Sequence[str]) -> Iterator[Sequence[str]]:
    for start in range(0, len(items), _ACCOUNTS_PER_QUERY):
        yield items[start : start + _ACCOUNTS_PER_QUERY]


async def fetch_claimed_domains(
    client: httpx.AsyncClient,
    login: SalesforceLogin,
    accounts: Sequence[str],
    *,
    now: dt.datetime,
) -> dict[str, frozenset[str]]:
    """The domains Salesforce lists for each linked Account it returned, by Account.

    Raises ``SalesforceError`` if signing in or any query fails, so a partial
    read is never mistaken for the whole answer.
    """
    if not accounts:
        return {}
    token = await _access_token(client, login, now)
    records: list[Mapping[str, Any]] = []
    for chunk in _chunks(sorted(accounts)):
        records.extend(await _query(client, login, token, _soql(login.domain_field, chunk)))
    return _claims_by_account(records, accounts, login.domain_field)
