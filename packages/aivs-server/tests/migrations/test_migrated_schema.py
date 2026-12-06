"""The protections that exist only in migrations, checked in a migrated database.

The suite builds its schema with ``create_all`` plus hand-written triggers, so a
test of the append-only triggers or the membership exclusion constraint proves
the *fixture's* DDL, not the migration's. ``alembic check`` cannot help: it
compares tables and columns and sees neither triggers nor exclusion constraints.
A migration that dropped one would pass every other gate. This test runs the
real migrations into a scratch database of its own and asks Postgres what
exists.

Its own database, never the suite's: a second process holding locks on
``aivs_test`` makes the suite hang (CLAUDE.md section 3). The name derives from
the test database URL, so a concurrent run against ``aivs_ci`` migrates into
``aivs_ci_migrations`` and the two never meet.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Enum as SAEnum
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from aivs_server.db.engine import PrivilegeRefusedError
from aivs_server.db.models import Base
from tests.conftest import TEST_DATABASE_URL, TEST_SECRET_KEY_FILE

pytestmark = [pytest.mark.db, pytest.mark.slow]

ALEMBIC_INI = Path(__file__).resolve().parents[2] / "alembic.ini"


@pytest.fixture(scope="module")
def migrated_url() -> Iterator[str]:
    """Create an empty scratch database, migrate it to head, yield its URL."""
    test_url = make_url(TEST_DATABASE_URL)
    scratch = f"{test_url.database}_migrations"
    admin = create_engine(test_url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)'))
        connection.execute(text(f'CREATE DATABASE "{scratch}"'))

    url = test_url.set(database=scratch).render_as_string(hide_password=False)
    names = (
        "AIVS_DATABASE_URL",
        "AIVS_MIGRATION_DATABASE_URL",
        "AIVS_SECRET_ENCRYPTION_KEY",
        "AIVS_SECRET_ENCRYPTION_KEY_FILE",
    )
    saved = {name: os.environ.get(name) for name in names}
    # Both names: alembic's env.py prefers AIVS_MIGRATION_DATABASE_URL. CI set
    # it job-wide, so this fixture migrated the CI database a second time and
    # left the scratch one empty -- green locally, where nobody sets it.
    os.environ["AIVS_DATABASE_URL"] = url
    os.environ["AIVS_MIGRATION_DATABASE_URL"] = url
    # The secrets migration refuses to run without a key. The file form, because
    # that is what a deployment outside dev uses, so what the migration must read.
    os.environ.pop("AIVS_SECRET_ENCRYPTION_KEY", None)
    os.environ["AIVS_SECRET_ENCRYPTION_KEY_FILE"] = str(TEST_SECRET_KEY_FILE)
    try:
        command.upgrade(Config(str(ALEMBIC_INI)), "head")
        yield url
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        with admin.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)'))
        admin.dispose()


def _scalars(url: str, sql: str, **params: str) -> set[str]:
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            return {row[0] for row in connection.execute(text(sql), params)}
    finally:
        engine.dispose()


_OVERLAP_ORG = "00000000-0000-4000-8000-000000000501"
_OVERLAP_CIRCLE = "00000000-0000-4000-8000-000000000502"


def _interval(connection: Any, joined: str, left: str | None) -> None:
    connection.execute(
        text(
            "INSERT INTO circle_memberships "
            "(circle_id, org_id, role, joined_at, left_at, ended_by) "
            "VALUES (:circle, :org, 'member', CAST(:joined AS timestamptz), "
            "CAST(:left AS timestamptz), CASE WHEN :left IS NULL THEN NULL ELSE 'operator' END)"
        ),
        {"circle": _OVERLAP_CIRCLE, "org": _OVERLAP_ORG, "joined": joined, "left": left},
    )


@pytest.mark.requirement("SF-43")
def test_membership_intervals_cannot_overlap(migrated_url: str):
    """Attempted, not looked up by name: autogenerate never emits an exclusion
    constraint, so one with the wrong operator would pass every other gate."""
    engine = create_engine(migrated_url)
    try:
        with engine.connect() as connection:
            connection.execute(
                text(
                    "INSERT INTO organizations "
                    "(id, name, slug, org_type, status, stix_identity_id) "
                    "VALUES (:org, 'Overlap', 'overlap-firm', 'gsib', 'active', :identity)"
                ),
                {"org": _OVERLAP_ORG, "identity": f"identity--{_OVERLAP_ORG}"},
            )
            connection.execute(
                text(
                    "INSERT INTO circles (id, slug, name, minimum_tlp, is_active) "
                    "VALUES (:circle, 'overlap-circle', 'Overlap', 'amber', true)"
                ),
                {"circle": _OVERLAP_CIRCLE},
            )
            _interval(connection, "2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z")
            # The pair: an interval starting where the last ended is not an overlap.
            _interval(connection, "2026-03-01T00:00:00Z", "2026-05-01T00:00:00Z")
            with pytest.raises(DBAPIError, match="ex_circle_memberships_no_overlap"):
                _interval(connection, "2026-04-01T00:00:00Z", None)
            connection.rollback()
    finally:
        engine.dispose()


_SEED_ORG = "00000000-0000-4000-8000-000000000001"
_SEED_SUBMISSION = "00000000-0000-4000-8000-000000000002"
_SEED_STATEMENTS = (
    "INSERT INTO organizations (id, name, slug, org_type, status, stix_identity_id) "
    "VALUES (:org, 'Seed', 'seed-org', 'gsib', 'active', :identity)",
    "INSERT INTO submissions (id, state, tlp, discovery_scope, distribute_anonymously, title, "
    "owner_tag) VALUES (:submission, 'draft', 'amber', 'ai_system', false, 's', 'seed-tag')",
    "INSERT INTO attribution.submitters (submission_id, org_id) VALUES (:submission, :org)",
    "INSERT INTO submission_transitions (submission_id, to_state) VALUES (:submission, 'draft')",
    "INSERT INTO audit_log (actor_type, action, outcome, details) "
    "VALUES ('system', 'seed', 'success', '{}')",
    "INSERT INTO audit_stream_modes (mode, reason) VALUES ('full', 'seed')",
    "INSERT INTO submission_triage (submission_id, transition_id, content_sha256, disposition, "
    "findings, rules_version) SELECT :submission, id, repeat('0', 64), 'ready_for_review', "
    "'[]', 'seed' FROM submission_transitions WHERE submission_id = :submission",
    "INSERT INTO operators (id, org_id, email, display_name, roles, is_active, "
    "failed_login_count) VALUES "
    "(:org, :org, 'seed@seed.test', 'Seed', ARRAY['analyst']::operator_role[], true, 0)",
    "INSERT INTO documents (id, owner_org_id, author_operator_id, state, tlp, title, "
    "dek_sealed, version) VALUES (:submission, :org, :org, 'draft', 'amber', 's', 'x', 1)",
    "INSERT INTO document_versions (document_id, number, content_sha256, body_sealed, "
    "author_operator_id) VALUES (:submission, 1, repeat('0', 64), 'x', :org)",
    "INSERT INTO document_comments (id, document_id, version_number, body_sealed, "
    "author_operator_id) VALUES (:submission, :submission, 1, 'x', :org)",
    "INSERT INTO document_reads (document_id, version_number, org_id) "
    "VALUES (:submission, 1, :org)",
    "INSERT INTO model_reads (triage_id, submission_id, provider, model_id, prompt_template, "
    "content_tlp, outcome, findings) SELECT id, :submission, 'local', 'seed', 'seed', 'amber', "
    "'no_findings', '[]' FROM submission_triage WHERE submission_id = :submission",
    "INSERT INTO acknowledgments (org_id, submission_id, ack_type, via) "
    "VALUES (:org, :submission, 'retrieved', 'taxii')",
)


def _seed_append_only_rows(url: str) -> None:
    """One row in each append-only table: a row-level trigger never fires on an
    empty table, so a refusal test against one proves nothing."""
    engine = create_engine(url)
    try:
        with engine.begin() as connection:
            for statement in _SEED_STATEMENTS:
                connection.execute(
                    text(statement),
                    {
                        "org": _SEED_ORG,
                        "submission": _SEED_SUBMISSION,
                        "identity": f"identity--{_SEED_ORG}",
                    },
                )
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def seeded_url(migrated_url: str) -> str:
    _seed_append_only_rows(migrated_url)
    return migrated_url


#: Each append-only table, and a column an UPDATE can name in it.
_APPEND_ONLY = {
    "audit_log": "id",
    "submission_transitions": "id",
    "audit_stream_modes": "id",
    # Who filed what (Phase P): rewriting it would re-attribute a filing.
    "attribution.submitters": "org_id",
    # What a model said (Phase O slice 4): the record a bad release is found by.
    "model_reads": "id",
    # A document's saved bodies, its comments and the receipts of its reads (Phase I).
    "document_versions": "id",
    "document_comments": "id",
    "document_reads": "id",
    # Receipts: the record a member's regulator is shown (T17).
    "acknowledgments": "id",
}


@pytest.mark.parametrize("table", list(_APPEND_ONLY))
@pytest.mark.parametrize(
    "statement",
    ["UPDATE {table} SET {column} = {column}", "DELETE FROM {table}", "TRUNCATE {table} CASCADE"],
    ids=["update", "delete", "truncate"],
)
@pytest.mark.requirement("NFR-S6")
def test_append_only_tables_refuse_to_change_and_still_accept_inserts(
    seeded_url: str, table: str, statement: str
):
    """Attempted, not looked up by name: a trigger of the right name that fires
    BEFORE INSERT, or calls a no-op, passed the name check."""
    engine = create_engine(seeded_url)
    try:
        with engine.connect() as connection:
            with pytest.raises(PrivilegeRefusedError, match="append-only"):
                connection.execute(text(statement.format(table=table, column=_APPEND_ONLY[table])))
            connection.rollback()
            count = connection.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()  # noqa: S608 - table from the parametrize list
    finally:
        engine.dispose()
    assert count >= 1


_OFFBOARDED_ORG = "00000000-0000-4000-8000-000000000301"


def _update_offboarded(url: str, change: str) -> str | None:
    """Apply ``change`` to an offboarded organisation; the refusal's text, or ``None``."""
    insert = text(
        "INSERT INTO organizations (id, name, slug, org_type, status, stix_identity_id) "
        "VALUES (:id, 'Gone', 'gone-bank', 'gsib', 'offboarded', :identity) "
        "ON CONFLICT (id) DO NOTHING"
    )
    update = text(f"UPDATE organizations SET {change} WHERE id = :id")  # noqa: S608 - change from the parametrize list
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            connection.execute(
                insert, {"id": _OFFBOARDED_ORG, "identity": f"identity--{_OFFBOARDED_ORG}"}
            )
            try:
                connection.execute(update, {"id": _OFFBOARDED_ORG})
            except DBAPIError as refusal:
                return str(refusal)
            finally:
                connection.rollback()
    finally:
        engine.dispose()
    return None


@pytest.mark.parametrize(
    ("change", "refused"),
    [
        ("status = 'active'", True),
        ("status = 'suspended'", True),
        ("legal_hold_since = NULL, legal_hold_reason = NULL", False),
    ],
)
def test_an_offboarded_organisation_stays_offboarded(migrated_url: str, change: str, refused: bool):
    """Attempted, not looked up by name. The pair is a column other than status,
    which lifting a legal hold on an offboarded organisation has to write."""
    refusal = _update_offboarded(migrated_url, change)

    assert (refusal is not None and "is offboarded" in refusal) is refused, refusal


def test_one_hosting_isac_and_rule_eligibility_exist_in_the_migrated_schema(migrated_url: str):
    """Neither is compared by alembic check, so a migration that lost one would
    pass every other gate."""
    indexes = _scalars(
        migrated_url, "SELECT indexname FROM pg_indexes WHERE tablename = 'organizations'"
    )
    checks = _scalars(
        migrated_url,
        "SELECT conname FROM pg_constraint WHERE conrelid = 'circles'::regclass AND contype = 'c'",
    )
    assert "uq_organizations_one_admin" in indexes
    assert "uq_organizations_one_automation" in indexes
    assert any("rule_admits_eligible_types" in name for name in checks), checks


@pytest.mark.parametrize("org_type", ["admin", "automation"])
def test_the_migrated_schema_refuses_a_second_isac_organisation(migrated_url: str, org_type: str):
    """Attempted, not looked up by name: a non-unique index, or one with the wrong
    predicate, of the right name passed the check above."""
    insert = text(
        "INSERT INTO organizations (id, name, slug, org_type, status, stix_identity_id) "
        "VALUES (:id, :slug, :slug, :org_type, 'active', :identity)"
    )

    def row(index: int) -> dict[str, str]:
        org_id = f"00000000-0000-4000-8000-0000000001{index:02d}"
        return {
            "id": org_id,
            "slug": f"second-{org_type}-{index}",
            "org_type": org_type,
            "identity": f"identity--{org_id}",
        }

    engine = create_engine(migrated_url)
    try:
        with engine.connect() as connection:
            connection.execute(insert, row(1))
            with pytest.raises(DBAPIError, match="uq_organizations_one_"):
                connection.execute(insert, row(2))
            connection.rollback()
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("columns", "values", "check"),
    [
        ("status", "'affected'", "affected_says_what_is_done"),
        ("status", "'not_affected'", "not_affected_says_why"),
        (
            "status, justification",
            "'fixed', 'component_not_present'",
            "justification_only_when_not_affected",
        ),
    ],
    ids=["affected", "not-affected", "justification-on-fixed"],
)
def test_the_migrated_schema_refuses_a_posture_vex_would_reject(
    migrated_url: str, columns: str, values: str, check: str
):
    """VEX's rules are in the migration, not only the model: attempted, not looked up."""
    org_id = "00000000-0000-4000-8000-000000000301"
    engine = create_engine(migrated_url)
    try:
        with engine.connect() as connection:
            connection.execute(
                text(
                    "INSERT INTO organizations "
                    "(id, name, slug, org_type, status, stix_identity_id) "
                    "VALUES (:id, 'Vex', 'vex-firm', 'gsib', 'active', :identity)"
                ),
                {"id": org_id, "identity": f"identity--{org_id}"},
            )
            with pytest.raises(DBAPIError, match=check):
                connection.execute(
                    text(
                        f"INSERT INTO org_postures (org_id, vulnerability_stix_id, {columns}) "  # noqa: S608 - columns and values from the parametrize list
                        f"VALUES (:org, 'vulnerability--x', {values})"
                    ),
                    {"org": org_id},
                )
            connection.rollback()
    finally:
        engine.dispose()


_LEAVER_ORG = "00000000-0000-4000-8000-000000000401"
_LEAVER_CIRCLE = "00000000-0000-4000-8000-000000000402"
_LEAVER_ROWS = (
    "INSERT INTO organizations (id, name, slug, org_type, status, stix_identity_id) "
    "VALUES (:org, 'Leaver', 'leaver-firm', 'gsib', 'offboarded', :identity)",
    "INSERT INTO circles (id, slug, name, minimum_tlp, is_active) "
    "VALUES (:circle, 'leaver-circle', 'Leaver circle', 'amber', true)",
)


def _close_interval_as(connection: Any, ended_by: str) -> None:
    params = {"org": _LEAVER_ORG, "circle": _LEAVER_CIRCLE, "identity": f"identity--{_LEAVER_ORG}"}
    for statement in _LEAVER_ROWS:
        connection.execute(text(statement), params)
    connection.execute(
        text(
            "INSERT INTO circle_memberships "
            "(circle_id, org_id, role, joined_at, left_at, ended_by) "
            "VALUES (:circle, :org, 'member', now() - interval '1 day', now(), :ended_by)"
        ),
        {**params, "ended_by": ended_by},
    )


def test_the_migrated_schema_knows_an_interval_closed_by_offboarding(migrated_url: str):
    """A changed check constraint is invisible to ``alembic check``: attempted, not compared."""
    engine = create_engine(migrated_url)
    try:
        with engine.connect() as connection:
            _close_interval_as(connection, "offboarding")
            connection.rollback()
            with pytest.raises(DBAPIError, match="ended_by_known"):
                _close_interval_as(connection, "unknown")
            connection.rollback()
    finally:
        engine.dispose()


@pytest.mark.requirement("SF-65")
@pytest.mark.parametrize(
    ("table", "constraint", "terms"),
    [
        (
            "portal_sessions",
            "ck_portal_sessions_exactly_one_binding",
            ("cert_fingerprint IS NOT NULL", "device_cookie_hash IS NOT NULL"),
        ),
        (
            "operators",
            "ck_operators_federated_identity_complete",
            ("federated_issuer IS NULL", "federated_subject IS NULL"),
        ),
    ],
)
def test_a_session_has_exactly_one_binding_in_the_migrated_schema(
    migrated_url: str, table: str, constraint: str, terms: tuple[str, ...]
):
    """alembic check does not compare check constraints. Without the first, a
    session row with no binding at all -- a bare cookie -- could exist, and
    each resolver checks only its own kind. The definition is read, not just
    the name, so a constraint that checks nothing does not pass."""
    definitions = _scalars(
        migrated_url,
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid = CAST(:table AS regclass) AND conname = :name",
        table=table,
        name=constraint,
    )
    assert len(definitions) == 1, constraint
    definition = definitions.pop()
    for term in terms:
        assert term in definition, definition


@pytest.mark.requirement("SF-108")
@pytest.mark.parametrize(
    ("table", "constraint", "terms"),
    [
        (
            "operators",
            "ck_operators_directory_deactivation_is_off",
            ("directory_deactivated_at IS NULL", "NOT is_active", "federated_issuer IS NOT NULL"),
        ),
        (
            "mail_domain_changes",
            "ck_mail_domain_changes_open_matches_status",
            ("closed_at IS NULL", "closed_at IS NOT NULL", "'rejected'"),
        ),
        (
            "mail_domain_changes",
            "ck_mail_domain_changes_only_additions_conflict",
            ("'conflict'", "'add'"),
        ),
    ],
)
def test_the_directory_and_salesforce_checks_exist_in_the_migrated_schema(
    migrated_url: str, table: str, constraint: str, terms: tuple[str, ...]
):
    """Q44 and Q46's checks, read from a migrated schema (CLAUDE.md section 7):
    alembic check compares neither check constraints nor an index's predicate."""
    definitions = _scalars(
        migrated_url,
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid = CAST(:table AS regclass) AND conname = :name",
        table=table,
        name=constraint,
    )
    assert len(definitions) == 1, constraint
    definition = definitions.pop()
    for term in terms:
        assert term in definition, definition


def test_one_open_change_per_domain_is_an_index_on_open_rows_in_the_migrated_schema(
    migrated_url: str,
):
    definitions = _scalars(
        migrated_url,
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'uq_mail_domain_changes_one_open'",
    )
    assert len(definitions) == 1
    definition = definitions.pop()
    assert "UNIQUE" in definition
    assert "WHERE (closed_at IS NULL)" in definition, definition


def _declared_enum_labels() -> dict[str, set[str]]:
    """Every native enum type the models declare, with the labels it stores."""
    return {
        column.type.name: set(column.type.enums)
        for table in Base.metadata.tables.values()
        for column in table.columns
        if isinstance(column.type, SAEnum) and column.type.name
    }


def _migrated_enum_labels(url: str) -> dict[str, set[str]]:
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT t.typname, e.enumlabel FROM pg_type t "
                    "JOIN pg_enum e ON e.enumtypid = t.oid"
                )
            ).all()
    finally:
        engine.dispose()
    labels: dict[str, set[str]] = {}
    for type_name, label in rows:
        labels.setdefault(type_name, set()).add(label)
    return labels


@pytest.mark.requirement("NFR-M2")
def test_every_enum_type_holds_exactly_the_labels_its_python_enum_declares(migrated_url: str):
    """``alembic check`` compares neither enum types nor their labels.

    The suite builds its types from the Python enums with ``create_all``, so a
    value added to a ``StrEnum`` without its ``ALTER TYPE ... ADD VALUE``
    migration passes every test and fails in production on the first write --
    and a migration adding a value the code no longer declares is invisible too.
    """
    migrated = _migrated_enum_labels(migrated_url)
    declared = _declared_enum_labels()

    mismatched = {
        name: {"declared": sorted(labels), "migrated": sorted(migrated.get(name, set()))}
        for name, labels in declared.items()
        if migrated.get(name) != labels
    }
    assert not mismatched, mismatched


@pytest.mark.requirement("SF-78")
@pytest.mark.parametrize(
    ("roles", "expires_in_days"),
    [("{auditor}", None), ("{auditor,isac_editor}", 1)],
    ids=["no-end-date", "with-another-role"],
)
def test_the_migrated_schema_refuses_an_auditor_without_its_terms(
    migrated_url: str, roles: str, expires_in_days: int | None
):
    """Attempted, not looked up: the migration's constraint, not the model's."""
    org_id = "00000000-0000-4000-8000-000000000501"
    engine = create_engine(migrated_url)
    try:
        with engine.connect() as connection:
            connection.execute(
                text(
                    "INSERT INTO organizations "
                    "(id, name, slug, org_type, status, stix_identity_id) "
                    "VALUES (:id, 'Audited', 'audited-firm', 'gsib', 'active', :identity)"
                ),
                {"id": org_id, "identity": f"identity--{org_id}"},
            )
            with pytest.raises(DBAPIError, match="auditor_alone_and_expiring"):
                connection.execute(
                    text(
                        "INSERT INTO operators (org_id, email, display_name, roles, "
                        "role_expires_at, totp_secret_encrypted, is_active, failed_login_count) "
                        "VALUES (:org, 'a@audited.test', 'A', CAST(:roles AS operator_role[]), "
                        "now() + make_interval(days => CAST(:days AS integer)), '', true, 0)"
                    ),
                    {"org": org_id, "roles": roles, "days": expires_in_days},
                )
            connection.rollback()
    finally:
        engine.dispose()


@pytest.mark.requirement("SF-101")
@pytest.mark.parametrize(
    ("assignments", "check"),
    [
        ("state = 'finished'", "finished_has_report"),
        ("report_submission_id = :submission", "report_link_complete"),
        (
            "report_submission_id = :submission, finished_version_number = 1",
            "report_only_once_finished",
        ),
    ],
    ids=["finished-without-report", "half-a-link", "report-on-a-draft"],
)
def test_the_migrated_schema_holds_a_documents_report_link_to_its_shape(
    seeded_url: str, assignments: str, check: str
):
    """The artifact route authorises through this link, and ``alembic check``
    compares no check constraint: each is attempted against the migration."""
    params = {"document": _SEED_SUBMISSION, "submission": _SEED_SUBMISSION}
    engine = create_engine(seeded_url)
    try:
        with engine.connect() as connection:
            connection.execute(
                text(
                    "UPDATE documents SET state = 'finished', "
                    "report_submission_id = :submission, finished_version_number = 1 "
                    "WHERE id = :document"
                ),
                params,
            )
            connection.execute(
                text("UPDATE documents SET state = 'archived' WHERE id = :document"), params
            )
            connection.rollback()
            with pytest.raises(DBAPIError, match=check):
                connection.execute(
                    text(f"UPDATE documents SET {assignments} WHERE id = :document"),  # noqa: S608 - assignments from the parametrize list
                    params,
                )
            connection.rollback()
    finally:
        engine.dispose()


_PROPOSAL_ROW = (
    "INSERT INTO submission_proposals (submission_id, kind, target_stix_id, target_modified, "
    "target_owner_token, changes) VALUES (:submission, CAST(:kind AS submission_kind), "
    "'vulnerability--00000000-0000-4000-8000-000000000003', now(), 'token', '{}')"
)


@pytest.mark.requirement("SF-103")
@pytest.mark.parametrize(
    ("statements", "constraint"),
    [
        ((_PROPOSAL_ROW,), "fk_submission_proposals_submission_id_kind"),
        (
            ("UPDATE submissions SET kind = 'proposal' WHERE id = :submission",),
            None,
        ),
        (
            (
                "UPDATE submissions SET kind = 'proposal', state = 'submitted' "
                "WHERE id = :submission",
            ),
            "proposal_never_leaves_draft",
        ),
        (
            (
                "UPDATE submissions SET kind = 'proposal' WHERE id = :submission",
                _PROPOSAL_ROW,
                "UPDATE submission_proposals SET outcome = 'accepted', decided_at = now() "
                "WHERE submission_id = :submission",
            ),
            "accepted_names_its_version",
        ),
        (
            (
                "UPDATE submissions SET kind = 'proposal' WHERE id = :submission",
                _PROPOSAL_ROW,
                "UPDATE submission_proposals SET outcome = 'declined' "
                "WHERE submission_id = :submission",
            ),
            "decided_unless_open",
        ),
    ],
    ids=[
        "row-for-a-content-submission",
        "a-proposal-draft-is-fine",
        "a-proposal-submitted",
        "accepted-naming-nothing",
        "declined-with-no-time",
    ],
)
def test_the_migrated_schema_keeps_a_proposal_a_proposal(
    seeded_url: str, statements: tuple[str, ...], constraint: str | None
):
    """A proposal row belongs only to a proposal, which never leaves draft.

    The composite key and the checks live in the migration; ``alembic check``
    compares no check constraint, so each is attempted against it.
    """
    params = {"submission": _SEED_SUBMISSION, "kind": "proposal"}
    engine = create_engine(seeded_url)
    try:
        with engine.connect() as connection:
            *setup, attempted = statements
            for statement in setup:
                connection.execute(text(statement), params)
            refused = pytest.raises(DBAPIError, match=constraint) if constraint else nullcontext()
            with refused:
                connection.execute(text(attempted), params)
            connection.rollback()
    finally:
        engine.dispose()


_GUARD_FUNCTIONS = (
    "aivs_guard.acting_org()",
    "aivs_guard.own_submissions()",
    "aivs_guard.acting_memberships()",
    "aivs_guard.claim_signing_key()",
)


def _function_definitions(url: str) -> dict[str, str]:
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            return {
                signature: connection.execute(
                    text("SELECT pg_get_functiondef(CAST(:signature AS regprocedure))"),
                    {"signature": signature},
                ).scalar_one()
                for signature in _GUARD_FUNCTIONS
            }
    finally:
        engine.dispose()


@pytest.mark.requirement("SF-112")
def test_the_migration_writes_the_guard_the_suite_tests(migrated_url: str):
    """The suite builds the guard from ``row_security.GUARD_FUNCTIONS``; the
    migration writes its own copy. A proof against the module's text proves the
    migration only while the two are the same."""
    assert _function_definitions(migrated_url) == _function_definitions(TEST_DATABASE_URL)


@pytest.mark.requirement("SF-112")
def test_the_migration_switches_row_security_on_and_closes_the_key(migrated_url: str):
    guarded = _scalars(
        migrated_url,
        "SELECT relname FROM pg_class WHERE relrowsecurity "
        "AND relnamespace = 'public'::regnamespace",
    )
    callable_by_anyone = _scalars(
        migrated_url,
        "SELECT proname FROM pg_proc WHERE pronamespace = 'aivs_guard'::regnamespace "
        "AND has_function_privilege('public', oid, 'EXECUTE')",
    )
    keys = _scalars(migrated_url, "SELECT length(key)::text FROM aivs_guard.claim_key")

    assert guarded == {"stix_objects", "distributions", "submissions", "embargoes"}
    assert callable_by_anyone == set()
    assert keys == {"32"}


@pytest.mark.requirement("SF-112")
def test_a_filer_is_checked_against_its_submission_at_commit(migrated_url: str):
    """The filer is recorded before its submission, which the member login may
    insert only as its own (R32); a key checked at once refuses that order.
    ``alembic check`` does not compare a key's deferral, so this asks Postgres."""
    deferral = _scalars(
        migrated_url,
        "SELECT condeferrable::text || ' ' || condeferred::text FROM pg_constraint "
        "WHERE conname = 'fk_submitters_submission_id'",
    )

    assert deferral == {"true true"}
