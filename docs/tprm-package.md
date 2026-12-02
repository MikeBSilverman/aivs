# Third-party risk package

Status: draft, 2026-12-02. Assembled from this repository for a member firm's
third-party risk (TPRM) review of an ISAC that runs AIVS. Every answer points at
the document or test that holds it; where something is not yet true, the answer
says "not yet" and where it is planned. Nothing here is a contractual commitment
(`commercial-terms.md` lists those an ISAC will be asked for, and which are not
yet offered).

A reviewer should read it with two facts in mind. AIVS is software an ISAC runs,
not a service a vendor operates: each instance serves one ISAC, on its own
hosting or on a dedicated instance Aequora hosts for it. And the code is public
(Apache-2.0), so every claim below can be checked against the source, the tests
and their history.

---

## 1. What it is, and what it holds

| Question | Answer | Evidence |
| --- | --- | --- |
| What does the system do? | The ISAC's vulnerability desk: one page per vulnerability, from a pre-CVE finding under embargo to the fix and its verification, delivered to members over TAXII 2.1 and a portal, with proof of delivery. | `system-overview.md` §1 |
| What data does it hold? | Vulnerability intelligence (STIX objects) up to TLP:RED, embargo and distribution records, members' own posture statements, an append-only audit trail, and the people who use it (name, work email, roles, credential hashes). No payment data, no customer data of member firms, no personal data in intelligence by design. | `data-inventory.md` |
| Is personal data held? | Only of the people who sign in: email, display name, roles, an Argon2id password hash, a sealed TOTP seed, sign-in times. A leaving organisation's people are pseudonymised. | `data-inventory.md` (`operators`); `operator-runbook.md` §7.2a |
| Multi-tenant? | No. One instance serves one ISAC; several ISACs would federate between instances, never share a database. | `system-overview.md` §1 ("ISAC-in-a-box") |

## 2. Access control

| Question | Answer | Evidence |
| --- | --- | --- |
| How do machines authenticate? | Mutual TLS with a client certificate issued by the ISAC's own CA, whose root is held offline. The fingerprint is the identity; revocation is checked on every request. | `deployment-topology.md` §2-3 |
| How do people authenticate? | Password (Argon2id, 12 characters minimum) **and** TOTP, on a session bound to the firm's certificate; or the ISAC's identity provider with a second factor, on a separate listener, capped at TLP:AMBER+STRICT and never embargoed content. Each TOTP code signs in once. | `authz-model.md`; `identity-federation.md`; SF-73 |
| Who decides what a member sees? | Circle membership, as an interval, checked on every read; embargoes by a visibility time compared on every read. No administrator bypasses circle membership. | `authz-model.md`; `system-overview.md` §2 |
| Can the ISAC's staff publish without a person? | No. Validating and distributing need a person with the `isac_editor` role, signed in with password and TOTP. No certificate can. | `system-overview.md` §2; authorization matrix |
| How is authorization tested? | Every route is run as every kind of caller and its answer compared with a table; the published table in `authz-model.md` is checked against the tested one. | `tests/authz_matrix/`; NFR-S1, NFR-S2 |
| How are a firm's people added and removed? | By the firm's own org admin or the ISAC's membership staff; an invited person sets their own password and second factor with a one-time code on the firm's certificate. Deactivation ends their sessions at once. | SF-110; `operator-runbook.md` §2.6 |
| Joiner/mover/leaver from our directory? | Optional SCIM deprovisioning from the member directory, and an hourly mail-domain sync from the ISAC's CRM with human approval. | SF-108, SF-105 |

## 3. Encryption

| Question | Answer | Evidence |
| --- | --- | --- |
| In transit? | TLS 1.2 and 1.3 only, preferring the hybrid post-quantum group X25519MLKEM768; mutual TLS on the member listener. | `deploy/nginx/nginx.conf`; SF-71; `pqc-readiness.md` |
| At rest, the intelligence? | Relies on the host's volume and backup encryption. STIX content is **not** encrypted by the application (residual R5); a customer-held key design (BYOK) is designed, not built. | `threat-model.md` R5; `encryption-design.md` |
| At rest, other secrets? | TOTP seeds, webhook signing keys and every text document are sealed by the application (AEAD under a key-encryption key read from a file, never the environment), each value naming its algorithm and key so either can be changed by a re-wrap. | `architecture.md` §7; runbook §7.4 |
| Key management service? | **Not yet.** The key-encryption key is a `0600` file on the application host. A KMS phase is on the roadmap before the first production member. | `system-overview.md` §8 |

## 4. Logging, monitoring and evidence

| Question | Answer | Evidence |
| --- | --- | --- |
| Is activity logged? | Every authentication, refusal, read of content, state change and administrative act, with the actor, the source address the proxy saw and a correlation id. | `architecture.md`; SF rows citing audit rows |
| Can the log be altered? | Not by the application: its database role holds no update, delete or truncate on evidence tables, which also carry a deny trigger; each exported event's hash chains to the one before. A database superuser could (residual R1). | NFR-S6; `threat-model.md` R1 |
| Can we take the log into our SIEM? | Yes: an auditor role reads a paged, hash-chained stream of the audit trail and receipts, in commit order; syslog over TLS forwarding is also built. | runbook §9.6; SF-78 |
| Can we prove we were told? | A member draws an evidence pack per vulnerability: every version as it reached the firm, when, its own receipts and its posture. | SF-79 |
| Is the platform monitored? | Health and readiness endpoints, Prometheus metrics, named detection rules raised to the ISAC, and a heartbeat for every background job. | `deployment-topology.md` §7 |

## 5. Secure development and vulnerability management

| Question | Answer | Evidence |
| --- | --- | --- |
| What runs on every change? | Formatting, lint, type checking, Bandit and Semgrep (SAST), a dependency audit of the lockfile, shell checks, migration drift, the full test suite with a coverage floor on the security modules, and secret scanning; CI also scans the container image and the workflows. | `CLAUDE.md` §2; `.github/workflows/` |
| How do you know the tests test anything? | Each security fix carries a mutation proof that puts the defect back and names the test that must fail; about 800 of them run nightly. | `CLAUDE.md` §2; `tests/mutations/` |
| Software bill of materials? | Yes, CycloneDX 1.6, reproducible from the lockfile; the image's base layer is scanned separately. | `scripts/generate-sbom.sh`; `CLAUDE.md` §2 |
| Security requirements? | Numbered security requirements, each pinned to the test that proves it, and a threat model with a residual risk register. | `security-requirements.md`; `threat-model.md` |
| Vulnerability reports in AIVS itself? | Private reporting through GitHub; acknowledgement within three business days, assessment within ten. There is no committed time to fix yet. | `SECURITY.md`; `commercial-terms.md` §7 |
| Independent penetration test? | **Not yet.** One is on the roadmap before the first production member, with a summary shared under NDA. | `commercial-terms.md` §6 |

## 6. Resilience

| Question | Answer | Evidence |
| --- | --- | --- |
| Recovery point and time? | Targets: no more than 24 hours of data lost to a total loss of the host, from the nightly backup; a restore by the runbook in under 4 hours. **Stated, not yet proved by a drill.** | NFR-A1, NFR-A2 ("Targets") |
| Does an outage leak embargoed content? | No: embargoes are enforced on every read by the clock, not by a job, so a stopped scheduler delays notices but releases nothing early. | NFR-A3; `system-overview.md` §2 |
| Can distribution be stopped in an incident? | Yes, one switch stops visibility, the embargo sweeper and notifications together. | `system-overview.md` §2 |
| Capacity? | Target about 250 organisations on one 8 vCPU / 32 GB host. **Stated, not yet load-tested.** | NFR-P1 to P4 ("Targets") |

## 7. Third parties

| Question | Answer | Evidence |
| --- | --- | --- |
| Subprocessors? | A self-hosted instance has none beyond the ISAC's own hosting. Optional integrations each reach one named service the ISAC chooses: its identity provider (SSO, SCIM), its CRM (Salesforce, read-only), its mail relay (digests), and a model provider for shadow triage, which must be local or a private endpoint the ISAC controls. A managed instance's list is not yet published (none runs). | `deployment-topology.md`; `commercial-terms.md` §5 |
| Does any AI service see our content? | Only if the ISAC configures a model provider, and only a local model or private endpoint; a fixed TLP ceiling per kind of model applies, and the model decides nothing. | SF-96, SF-97 |

## 8. What a reviewer should know is not done

These are the items a member's reviewer would otherwise find on their own.

- No independent penetration test yet (§5).
- No KMS; the key-encryption key is a file (§3).
- STIX content is not encrypted by the application (R5).
- Performance and recovery figures are targets, not measurements (§6).
- The STIX extension schemas are not yet published at a permanent address (R55).
- The open residual risks, each with its severity and owner, are in
  `threat-model.md`'s register.
