# Non-functional requirements

Each row is a property of the running system that a test proves today. The
rules are those of [`security-requirements.md`](security-requirements.md):
a row lands with its test, every id is applied as a `requirement` marker on
at least one collected test, every marker names a row, and
`tests/test_requirements_pinned.py` checks both directions.

The build plan sets targets for one instance at about 250 organisations,
5,000 vulnerabilities and 50,000 STIX objects a year. A row whose plan entry
is measured by a CI gate rather than a test (dependency auditing, complexity
limits) is not listed here: the gate is its own record, in CLAUDE.md §2.
Where a row's full requirement spans phases, the row states the part that is
pinned today and names the phase that extends it.

| Id | Requirement | Pinned by | Since |
| --- | --- | --- | --- |
| NFR-S1 | Every HTTP route refuses an unauthenticated caller, except a listed set of three probes; the route walker is held to a floor so it cannot pass by finding nothing; the portal refuses by redirecting to sign-in; and walking submission ids yields no existence oracle. WebSocket routes join the matrix in phase J. | `authz_matrix/test_authz_matrix.py`, `abuse/test_platform_abuse.py` | A |
| NFR-S2 | Revocation takes effect on the next request: a revoked certificate, a suspended or quarantined organisation, a signed-out session, a revoked certificate's portal sessions, and a closed membership interval. Grants (I) and delegations (K) join when they exist. | `unit/test_auth_mtls.py`, `unit/test_sessions.py`, `unit/test_isac_roles.py`, `unit/test_quarantine.py`, `unit/test_membership_intervals.py`, `authz_matrix/test_authz_matrix.py` | A |
| NFR-S5 | No content reaches the logs: the access log records each request once, structured, without its query string, and a failure to open a sealed secret logs neither the secret nor its ciphertext. | `unit/test_access_log.py`, `unit/test_secretbox.py` | A |
| NFR-S6 | Every evidence table is append-only (the audit log, submission transitions, stream modes, who filed what, model reads, document versions, comments and reads, and receipts): update, delete and truncate are refused by trigger, in the fixture schema and in the migrated one; and the application's database role cannot undo that: it is not a superuser, owns nothing, holds no update, delete or truncate on those tables (migration refuses a role that could), and is what the shipped stack connects as. Outside `dev`, `/readyz` answers 503 while the application is connected as a role that could undo the triggers. | `unit/test_append_only.py`, `migrations/test_migrated_schema.py`, `migrations/test_app_role_grants.py`, `unit/test_deployment_contract.py`, `unit/test_readiness_role.py`, `e2e/test_database_role.py` | A |
| NFR-S7 | Outside dev, the key-encryption key is read from a file that only its owner can read, never from the environment, and a rotation's previous key is held to the same rule. So are the digest relay's password and the member IdP client secret, when configured. | `unit/test_key_file.py`, `unit/test_smtp_settings.py`, `unit/test_member_sso.py` | A |
| NFR-S9 | Editorial verbs are human-only: `system_admin` runs the instance and holds none, and the ISAC's machine certificate alone cannot validate. | `unit/test_isac_roles.py` | A |
| NFR-S10 | Every table declares a data class in `data-inventory.md`, from a defined set, and no listed table is missing from the schema. Deletion of a departed member's operational data lands in phase H. | `unit/test_data_inventory.py` | A |
| NFR-S12 | Platform abuse is detectable: a detection finding is raised once per window, audited, and emitted as OCSF and CEF to the ISAC only; the failure-burst, bulk-retrieval, reveal and degraded-component rules each have a test that raises them; and the pause switch refuses distribution until released. A raise/no-raise pair for every rule is the target, not yet the state. | `unit/test_detections.py`, `unit/test_pause_distribution.py` | A |
| NFR-S13 | Logs and alerts reach the ISAC's own monitoring without custom work: every service in the stack is forwarded over syslog, forwarding insists on TLS, and a detection line carries OCSF and CEF through the production formatter. Security sightings as STIX and a cursor-polled audit API land in phase H. | `unit/test_log_forwarding.py` | A |
| NFR-S14 | Post-quantum readiness, the parts that exist: the proxy offers hybrid ML-KEM key exchange first, and every sealed value names its algorithm, so an unknown one is refused rather than guessed. The CBOM lands with the release tooling. | `unit/test_proxy_config.py`, `unit/test_secretbox.py` | A |
| NFR-S15 | Configuration fails closed on a name it does not know: outside dev, an `AIVS_*` variable that names no setting (other than the migrate step's, the suite's and e2e's own) stops the instance at startup, naming the variable and never its value; and every setting an operator may tune reaches the app container from `deploy/.env`, or is listed as fixed by the image with its reason. | `unit/test_unknown_settings.py`, `unit/test_deployment_contract.py` | A |
| NFR-A3 | A stopped background job delays and never leaks or loses: embargoed content becomes visible at its time whether or not the sweeper runs, and a failing scheduled run is recorded while the loop keeps going. | `unit/test_embargo.py`, `unit/test_background.py` | A |
| NFR-O2 | An operator-caused failure has a visible outcome: a malformed bundle and content the database refuses return the filing form with a 400, never a bare 500 or a silent success; and a webhook registered for an event no sender uses is refused with a 400 naming the events, rather than registered to stay silent. Workflow verbs refused by policy (a TLP floor, a pause) are not yet pinned here. | `unit/test_portal.py`, `unit/test_webhooks.py` | A |
| NFR-O3 | `/readyz` reports every component by name with its state and reason, and a degraded component is named without failing the liveness probe. | `unit/test_detections.py` | A |
| NFR-O5 | A component that degrades raises an alert, and `/metrics` reports each component and the queue backlogs. | `unit/test_detections.py` | A |
| NFR-O6 | Every component `/readyz` reports appears on the admin status page. | `unit/test_status_page.py` | A |
| NFR-D3 | A circle's TLP floor is enforced at distribution. The MSSP ceiling (K) and document grants (I) join when they exist. | `unit/test_submission_workflow.py` | A |
| NFR-U5 | The guided page names no STIX type and no STIX identifier: what a member's reviewer reads is "do this", "watch for" and "you are done when". The vulnerability page renders at three depths -- guided, standard, and technical (the JSON of each object's latest version the reader can see) -- chosen by `?depth=`, else the person's stored preference, else standard; every depth is the same page over the same objects, readiness, receipt and forms. | `unit/test_guidance.py`, `unit/test_reading_depth.py` | F |
| NFR-U6 | Guided depth is computed from the objects the caller can see and nothing else -- no stored text, no session -- so the same objects give the same guidance in any order. | `unit/test_guidance.py` | F |
| NFR-I1 | The TAXII 2.1 surface conforms to the specification, and every object in an inbound bundle is validated, not only the ones the server reads. | `taxii_conformance/`, `aivs-schemas` `test_extension_validation.py` | A |
| NFR-I2 | Every vocabulary is a standard's where one exists, and every addition is marked ours: the ISAC's assessment of the public record (`isac_assessment`, with the properties it differs on) adds to the public record's values rather than renaming them, and an assessment that adds or contradicts names where. Exporters as serialisers join with phase F's exports. | `aivs-schemas` `test_extension_2_0.py` | F |
| NFR-M2 | One description per thing, each pinned to the other: for each of the 1.0, 2.0 and provenance extensions, the JSON Schema and the `stix2` registration agree on properties, required properties and enumerated values; every property 2.0 carries over from 1.0 is described identically in both; the accepted discovery scopes agree with both schemas; every Postgres enum type in the migrated schema holds exactly the labels of the Python enum it stores; and each index column on `stix_objects` equals the place in `raw` it is extracted from, for rows written through ingest and for rows the migration backfills. | `aivs-schemas` `test_extension_validation.py` and `test_extension_2_0.py`, `unit/test_index_columns.py`, `migrations/test_migrated_schema.py`, `migrations/test_index_backfill.py` | D, E |
| NFR-M3 | Every row in this document and in `security-requirements.md` is pinned by at least one collected, unskipped test, and every pin names a row. | `test_requirements_pinned.py` | D |
| NFR-T2 | The Python runtime the container image is built from resolves reproducibly from the lockfile: two builds of the same commit, each from scratch, give byte-identical CycloneDX SBOMs (CLAUDE.md section 2, SBOM). The image's OS layer is scanned separately and is not claimed here. | `e2e/test_sbom_reproducible.py` | — |
| NFR-A1 | A restore from the nightly full dump (`pg_dump -Fc`, runbook section 6) brings back the record exactly: the audit log row for row and in order, its deny triggers, the application roles' grants (re-applied by the migration step), sessions, and sealed secrets that open under the configured key. So a total loss of the host loses at most what was committed since the last dump: 24 hours at the nightly cadence; an ISAC that needs less adds WAL archiving. | `e2e/test_recovery.py` | — |
| NFR-A4 | A restart of the application container loses no accepted request and no scheduled release: every write answered 201 around the restart is there afterwards (anything else was refused to its caller), and an embargo due during the restart is visible on its time (NFR-A3 covers the sweeper). | `e2e/test_recovery.py` | — |
| NFR-P5 | Every application connection, on both database logins, plans each query with its own values (`plan_cache_mode = force_custom_plan`), so a statement psycopg has prepared never falls back to a generic plan. Without it the load fixture measured a member's TAXII page a month behind at 3 ms for the first ten executions on a connection and 640 ms from the eleventh. | `unit/test_query_planning.py` | — |

## Where each kind of requirement is measured

A non-functional requirement is held in exactly one of three places, and a
reader should be able to tell which without asking:

| Category | Ids | Held by |
| --- | --- | --- |
| Security (S) | NFR-S* | rows above, plus every `SF-*` row in [`security-requirements.md`](security-requirements.md) |
| Availability and recovery (A) | NFR-A* | rows above; targets below |
| Operability (O) | NFR-O* | rows above |
| Data protection (D) | NFR-D* | rows above; retention by class in [`data-inventory.md`](data-inventory.md) |
| Usability (U) | NFR-U* | rows above |
| Interoperability (I) | NFR-I* | rows above |
| Maintainability (M) | NFR-M* | rows above, and the CLAUDE.md section 2 gates: formatting, lint (complexity at most 10, nesting at most 3), types, SAST (bandit, semgrep), dependency audit against the lockfile, secrets scan, migration drift, coverage floor 93% on the security modules, and the nightly mutation run |
| Performance and capacity (P) | NFR-P* | targets below; nothing measures them yet |
| Portability (T) | NFR-T* | targets below |

## Targets: stated, not yet proved

A target is a requirement the build plan or a decision sets, which no test
holds today. It is listed so that it is visible and can be argued with, not
because the system meets it. Nothing here should be read as enforced.

The ids are final: when a test comes to prove a target, the row moves to the
table above under the same id, in the same commit as the test.
`tests/test_requirements_pinned.py` refuses a `requirement` marker that names
a target still listed here, so a target cannot be proved and stay labelled
unproven, and refuses an id listed in both tables.

The performance and recovery figures were written on 2026-12-01, when the
build plan's own figures were no longer available, and confirmed by the owner
the same day (Mike, 2026-12-01). An ISAC that needs a recovery point under 24
hours adds WAL archiving (NFR-A1); the figure changes only if a pilot asks.

**Measured once, 2026-12-02.** `scripts/load-test.py` seeded NFR-P1's full
three-year volume (250 organisations, 15,000 vulnerabilities, 150,000 objects,
300,000 distribution rows) and timed the service functions the routes call, with
the application's custom planning (NFR-P5). Database work only, no HTTP or TLS;
on a 16-core, 15 GB development host, not the target hardware.

| Measure | p50 | p99 | Target |
| --- | --- | --- | --- |
| TAXII page, five-minute poll | 1.2 ms | 2.7 ms | NFR-P2: 500 ms |
| TAXII page, a month behind | 3.0 ms | 5.4 ms | NFR-P2: 500 ms |
| TAXII page, first poll from the beginning | 2.6 ms | 10.7 ms | NFR-P2: 500 ms |
| Distribution of 10 objects to 250 members, committed | 17.4 ms | 26.7 ms | NFR-P3: 2 s |
| Search | 378 ms | 412 ms (p95 398 ms) | NFR-P4: 1 s at p95 |

**Measured again, 2026-12-02, with row-level security** (R32, SF-112): the
member's reads on a member login under the policies, with a signed claim, as
the application runs them (`load-test.py bench --member-database-url`); same
volume and host.

| Measure | p50 | p99 | Target |
| --- | --- | --- | --- |
| TAXII page, five-minute poll | 1.5 ms | 3.2 ms | NFR-P2: 500 ms |
| TAXII page, a month behind | 5.1 ms | 7.3 ms | NFR-P2: 500 ms |
| TAXII page, first poll from the beginning | 5.7 ms | 18.0 ms | NFR-P2: 500 ms |
| Distribution of 10 objects to 250 members, committed | 17.2 ms | 29.0 ms | NFR-P3: 2 s |
| Search | 1,670 ms | 1,798 ms (p95 1,724 ms) | NFR-P4: 2 s at p95 |

Search reads every object the member may see, and the policies check each:
4.2 s at first, 1.7 s once the policies read the firm's memberships once per
query and search read each object once. With the policies bypassed the same
search takes 0.28 s.

**Measured again, 2026-12-05, with phase 2** (filings and embargoes under the
policies too); same volume and host.

| Measure | p50 | p99 | Target |
| --- | --- | --- | --- |
| TAXII page, five-minute poll | 3.6 ms | 5.7 ms | NFR-P2: 500 ms |
| TAXII page, a month behind | 5.6 ms | 10.6 ms | NFR-P2: 500 ms |
| TAXII page, first poll from the beginning | 5.8 ms | 17.7 ms | NFR-P2: 500 ms |
| Distribution of 10 objects to 250 members, committed | 17.0 ms | 25.4 ms | NFR-P3: 2 s |
| Search | 1,322 ms | 1,353 ms (p95 1,348 ms) | NFR-P4: 2 s at p95 |

The filings policy first wrote "reached through a distribution" and "the
firm's own" as two conditions joined by OR. The planner then hashed every
reachable filing up front and joined a month's rows before sorting, and the
month-behind page took 1.5 s at p99. Written as one EXISTS, it probes per row
(`row_security._SUBMISSION_VISIBLE`).

Before NFR-P5, the month-behind page measured 640 ms from a connection's
eleventh execution on, missing NFR-P2. The rows below stay targets until the
run is repeated on a schedule (weekly in CI, as planned) on the target hardware.

| Id | Target | How it will be proved | Status |
| --- | --- | --- | --- |
| NFR-P1 | One instance serves about 250 organisations, 5,000 vulnerabilities and 50,000 STIX objects a year, and three years of that history, on one host of 8 vCPU and 32 GB with PostgreSQL on the same host. | A load fixture seeded at three years' volume, run in CI weekly. | Plan |
| NFR-P2 | A TAXII `objects` poll of one page (default limit) at NFR-P1's volume answers in under 500 ms at p99, with 250 collectors polling every 5 minutes; `deployment-topology.md`'s monitoring table already alerts at p99 > 500 ms. | The load fixture, plus a query-plan test that the keyset index serves the poll (no sequential scan). | Decided (Mike, 2026-12-01) |
| NFR-P3 | A distribution of one submission to a circle of 250 members commits in under 2 s, including visibility rows, audit and notifications queued. | The load fixture. | Decided (Mike, 2026-12-01) |
| NFR-P4 | Search (SF-11) answers in under 2 s at p95 at NFR-P1's volume. Relaxed from 1 s (Mike, 2026-12-02): search reads every object the member may see, and row-level security on the member login (R32, SF-112) checks each one, about 150,000 at full volume; meeting 1 s would mean copying visibility onto each object and keeping it right through every embargo change, which is where a mistake leaks content. | The load fixture, reading on the member login under row-level security. | Decided (Mike, 2026-12-01; relaxed 2026-12-02) |
| NFR-A2 | Recovery time: a restore from backup to a serving instance takes under 4 hours by the runbook's steps, by someone who has not done it before. | The restore drill, timed, and the runbook test reading the steps (`test_deployment_contract.py`). | Decided (Mike, 2026-12-01) |
| NFR-T1 | The stack runs as shipped on Docker Engine 28 and Compose 2.33 or later on Linux x86-64 (Mike, 2026-10-15), with no host package beyond Docker. | The e2e job, run against the floor versions as well as the latest. | Decided |
