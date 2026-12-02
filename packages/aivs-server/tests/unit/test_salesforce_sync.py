"""Reading members' mail domains from Salesforce (Q44, SF-105).

Salesforce is played by an in-process transport, so each test sees exactly the
requests AIVS sends. The connected app's key is generated here, at test time.
What the sync *does* with what it read is in ``test_mail_domain_changes``.
"""

from __future__ import annotations

import datetime as dt
import functools
import json
import uuid
from collections.abc import Callable
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import ValidationError
from sqlalchemy import select

from aivs_schemas.enums import OrgType
from aivs_server import main as main_module
from aivs_server.db.models import MailDomainChange
from aivs_server.services.salesforce import (
    API_VERSION,
    SalesforceError,
    SalesforceLogin,
    fetch_claimed_domains,
    parse_domain_field,
)
from tests.unit.test_smtp_settings import _settings

INSTANCE = "https://isac.my.salesforce.com"
LOGIN = "https://login.salesforce.com"
BANK = uuid.UUID(int=1)
MERIDIAN = uuid.UUID(int=2)
BANK_ACCOUNT = "001A000001AbCdEFGH"
MERIDIAN_ACCOUNT = "001A000001ZyXwVUTS"
NOW = dt.datetime(2026, 12, 1, 12, tzinfo=dt.UTC)


@pytest.fixture(scope="module")
def key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def login(key) -> SalesforceLogin:
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return SalesforceLogin(
        instance_url=INSTANCE,
        login_url=LOGIN,
        client_id="connected-app-consumer-key",
        username="aivs-integration@isac.example",
        private_key=pem,
        domain_field="Email_Domains__c",
        timeout_seconds=5,
    )


class FakeSalesforce:
    """Answers the token request and the query; records every request."""

    def __init__(self, records: list[dict], *, instance_url: str = INSTANCE) -> None:
        self.records = records
        self.instance_url = instance_url
        self.requests: list[httpx.Request] = []
        self.token_status = 200
        self.query_status = 200
        self.pages: list[dict] | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/services/oauth2/token":
            body = {"access_token": "token-for-tests", "instance_url": self.instance_url}
            return httpx.Response(self.token_status, json=body)
        if self.query_status != 200:
            return httpx.Response(self.query_status, json=[{"errorCode": "INVALID_FIELD"}])
        if self.pages is not None:
            return httpx.Response(200, json=self.pages.pop(0))
        return httpx.Response(200, json={"done": True, "records": self.records})

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self))

    def queries(self) -> list[str]:
        return [r.url.params.get("q", "") for r in self.requests if "/query" in r.url.path]


def account(account_id: str, domains: str | None) -> dict:
    return {"attributes": {"type": "Account"}, "Id": account_id, "Email_Domains__c": domains}


async def fetch(fake: FakeSalesforce, login, accounts: dict[str, uuid.UUID]):
    """What the reader returns by Account, shown by the firm each test linked it to."""
    async with fake.client() as client:
        by_account = await fetch_claimed_domains(client, login, list(accounts), now=NOW)
    firms = {account.upper(): org_id for account, org_id in accounts.items()}
    return {firms[account]: domains for account, domains in by_account.items()}


# ---------------------------------------------------------------------------
# The field
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-105")
@pytest.mark.parametrize(
    ("text", "domains"),
    [
        ("bank.example", {"bank.example"}),
        ("Bank.Example; mail.bank.example,\nbücher.example", None),
        ("", set()),
        (None, set()),
    ],
)
def test_a_field_lists_domains_in_their_stored_form(text, domains):
    if domains is None:
        domains = {"bank.example", "mail.bank.example", "xn--bcher-kva.example"}
    assert parse_domain_field(text) == domains


@pytest.mark.requirement("SF-105")
@pytest.mark.parametrize("text", ["bank.example, *.bank.example", "alice@bank.example", "bank"])
def test_a_field_with_anything_but_domains_lists_nothing_at_all(text):
    """Not the parsable part: half a list would propose removing the other half."""
    assert parse_domain_field(text) is None


# ---------------------------------------------------------------------------
# Signing in and reading
# ---------------------------------------------------------------------------
@pytest.mark.requirement("SF-105")
async def test_the_sync_signs_in_with_a_short_assertion_and_reads_only_linked_accounts(login, key):
    fake = FakeSalesforce([account(BANK_ACCOUNT, "bank.example")])

    claimed = await fetch(fake, login, {BANK_ACCOUNT: BANK, MERIDIAN_ACCOUNT: MERIDIAN})

    assert claimed == {BANK: frozenset({"bank.example"})}, "Meridian's Account was not returned"
    token_request, query = fake.requests
    form = parse_qs(token_request.content.decode("ascii"))
    assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    claims = jwt.decode(
        form["assertion"][0],
        key.public_key(),
        algorithms=["RS256"],
        audience=LOGIN,
        options={"verify_exp": False},  # signed at NOW, a fixed instant
    )
    assert claims["iss"] == "connected-app-consumer-key"
    assert claims["sub"] == "aivs-integration@isac.example"
    assert claims["exp"] - NOW.timestamp() <= 180
    assert query.url.path == f"/services/data/{API_VERSION}/query"
    assert query.headers["authorization"] == "Bearer token-for-tests"
    assert query.method == "GET", "read only"
    assert fake.queries() == [
        "SELECT Id, Email_Domains__c FROM Account WHERE Id IN "
        "('001A000001AbCdEFGH', '001A000001ZyXwVUTS')"
    ]


@pytest.mark.requirement("SF-105")
async def test_an_account_whose_field_is_unreadable_is_left_out(login):
    fake = FakeSalesforce(
        [account(BANK_ACCOUNT, "bank.example, *.bank.example"), account(MERIDIAN_ACCOUNT, "")]
    )

    claimed = await fetch(fake, login, {BANK_ACCOUNT: BANK, MERIDIAN_ACCOUNT: MERIDIAN})

    assert claimed == {MERIDIAN: frozenset()}, "an empty field is an answer; a bad one is not"


async def test_an_account_id_matches_whatever_case_staff_typed(login):
    fake = FakeSalesforce([account(BANK_ACCOUNT, "bank.example")])
    assert await fetch(fake, login, {BANK_ACCOUNT.lower(): BANK}) == {
        BANK: frozenset({"bank.example"})
    }


@pytest.mark.requirement("SF-105")
async def test_a_token_for_another_salesforce_org_reads_nothing(login):
    fake = FakeSalesforce(
        [account(BANK_ACCOUNT, "bank.example")], instance_url="https://other.my.salesforce.com"
    )

    with pytest.raises(SalesforceError, match="different Salesforce org"):
        await fetch(fake, login, {BANK_ACCOUNT: BANK})
    assert fake.queries() == []


@pytest.mark.requirement("SF-105")
@pytest.mark.parametrize("failing", ["token_status", "query_status"])
async def test_a_refusal_at_either_step_is_an_error_not_an_empty_answer(login, failing):
    fake = FakeSalesforce([account(BANK_ACCOUNT, "bank.example")])
    setattr(fake, failing, 400)

    with pytest.raises(SalesforceError, match="refused"):
        await fetch(fake, login, {BANK_ACCOUNT: BANK})


async def test_paging_is_followed_on_the_same_instance_only(login):
    fake = FakeSalesforce([])
    following = f"/services/data/{API_VERSION}/query/01gxx-2000"
    fake.pages = [
        {
            "done": False,
            "nextRecordsUrl": following,
            "records": [account(BANK_ACCOUNT, "a.example")],
        },
        {"done": True, "records": [account(MERIDIAN_ACCOUNT, "b.example")]},
    ]
    claimed = await fetch(fake, login, {BANK_ACCOUNT: BANK, MERIDIAN_ACCOUNT: MERIDIAN})
    assert claimed == {BANK: frozenset({"a.example"}), MERIDIAN: frozenset({"b.example"})}
    assert str(fake.requests[-1].url) == f"{INSTANCE}{following}"

    fake.pages = [{"done": False, "nextRecordsUrl": "https://elsewhere.example/x", "records": []}]
    with pytest.raises(SalesforceError, match="next page"):
        await fetch(fake, login, {BANK_ACCOUNT: BANK})


async def test_nothing_linked_signs_in_to_nothing(login):
    fake = FakeSalesforce([])
    assert await fetch(fake, login, {}) == {}
    assert fake.requests == []


@pytest.mark.requirement("SF-105")
async def test_nothing_but_letters_digits_and_underscores_reaches_the_query(login):
    with pytest.raises(SalesforceError, match="18 letters or digits"):
        await fetch(FakeSalesforce([]), login, {"001A000001AbCdE') OR Id != ('": BANK})
    with pytest.raises(ValidationError, match="salesforce_domain_field"):
        _settings(salesforce_domain_field="Email_Domains__c FROM Contact --")


# ---------------------------------------------------------------------------
# Settings and the deployment
# ---------------------------------------------------------------------------
@pytest.fixture
def key_file(tmp_path: Path, login) -> Path:
    path = tmp_path / "salesforce-key.pem"
    path.write_text(login.private_key, encoding="utf-8")
    path.chmod(0o600)
    return path


def configured(key_file: Path, **overrides: object) -> dict[str, object]:
    return {
        "salesforce_instance_url": INSTANCE,
        "salesforce_client_id": "connected-app-consumer-key",
        "salesforce_username": "aivs-integration@isac.example",
        "salesforce_private_key_file": key_file,
    } | overrides


@pytest.mark.requirement("SF-105")
def test_outside_dev_the_key_comes_from_a_file(key_file, login):
    with pytest.raises(ValidationError, match="salesforce_private_key_file"):
        _settings(
            **configured(key_file, salesforce_private_key_file=None), salesforce_private_key="k"
        )
    read = SalesforceLogin.from_settings(_settings(**configured(key_file)))
    assert read is not None
    assert read.private_key == login.private_key.strip()


@pytest.mark.requirement("SF-105")
@pytest.mark.parametrize(
    "missing", ["salesforce_client_id", "salesforce_username", "salesforce_private_key_file"]
)
def test_a_named_instance_needs_its_whole_login(key_file, missing):
    with pytest.raises(ValidationError, match=missing.removesuffix("_file")):
        _settings(**configured(key_file, **{missing: ""}))


@pytest.mark.parametrize("field", ["salesforce_instance_url", "salesforce_login_url"])
def test_salesforce_is_reached_over_https_only(key_file, field):
    with pytest.raises(ValidationError, match="https"):
        _settings(**configured(key_file, **{field: "http://isac.my.salesforce.com"}))


def test_no_instance_named_reads_nothing_and_empty_means_unset(key_file):
    settings = _settings(salesforce_instance_url="", salesforce_private_key_file="")
    assert SalesforceLogin.from_settings(settings) is None


def test_the_overlay_mounts_the_key_as_a_file_and_the_base_stack_reads_none():
    root = Path(__file__).resolve().parents[4]
    overlay = yaml.safe_load((root / "docker-compose.salesforce.yml").read_text("utf-8"))
    app = overlay["services"]["app"]
    [mount] = app["volumes"]
    assert mount["target"] == app["environment"]["AIVS_SALESFORCE_PRIVATE_KEY_FILE"]
    assert mount["read_only"] is True
    assert "AIVS_SALESFORCE_PRIVATE_KEY" not in app["environment"]
    base = yaml.safe_load((root / "docker-compose.yml").read_text("utf-8"))
    assert not any(
        name.startswith("AIVS_SALESFORCE_") for name in base["services"]["app"]["environment"]
    )


# ---------------------------------------------------------------------------
# The job, end to end
# ---------------------------------------------------------------------------
@pytest.mark.db
@pytest.mark.requirement("SF-105")
async def test_the_hourly_job_proposes_what_salesforce_lists_for_linked_firms(
    app, session, make_org, key_file, monkeypatch
):
    """Through the job itself, whose ``app`` fixture gives it the test database."""
    bank = await make_org("bank", org_type=OrgType.GSIB)
    unlinked = await make_org("unlinked", org_type=OrgType.GSIB)
    bank.salesforce_account_id = BANK_ACCOUNT
    await session.commit()
    fake = FakeSalesforce([account(BANK_ACCOUNT, "bank.example")])
    patched: Callable[..., httpx.AsyncClient] = functools.partial(
        httpx.AsyncClient, transport=httpx.MockTransport(fake)
    )
    monkeypatch.setattr(main_module.httpx, "AsyncClient", patched)

    await main_module._read_salesforce_domains(_settings(**configured(key_file)))

    rows = (await session.scalars(select(MailDomainChange))).all()
    assert [(row.org_id, row.domain, row.status.value) for row in rows] == [
        (bank.id, "bank.example", "pending")
    ]
    assert unlinked.id not in {row.org_id for row in rows}
    assert json.dumps(fake.queries()).count("'") == 2, "one Account asked for"


async def test_the_job_is_registered_and_does_nothing_unconfigured():
    settings = _settings()
    names = [component.name for component in main_module.background_components(settings)]
    assert "salesforce_domains" in names
    assert await main_module._read_salesforce_domains(settings) is None


@pytest.mark.requirement("SF-105")
async def test_an_account_returned_without_its_field_is_left_out(login):
    """Absent is not empty: a field the integration user cannot read, or one
    configured in another case, must not read as "no domains"."""
    fake = FakeSalesforce([{"attributes": {"type": "Account"}, "Id": BANK_ACCOUNT}])

    assert await fetch(fake, login, {BANK_ACCOUNT: BANK}) == {}


async def test_the_field_name_is_matched_without_case(login):
    fake = FakeSalesforce([{"Id": BANK_ACCOUNT, "email_domains__C": "bank.example"}])

    assert await fetch(fake, login, {BANK_ACCOUNT: BANK}) == {BANK: frozenset({"bank.example"})}
