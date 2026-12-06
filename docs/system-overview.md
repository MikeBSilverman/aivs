# AIVS: goals, tenets and how it works

Status: summary as of 2026-12-02 (code at 4cc2678); docs/ are authoritative.

---

## 1. What AIVS is and why

**AIVS is the ISAC's vulnerability desk.** An ISAC (Information Sharing and Analysis Center) is a sector body whose member firms share threat information through it. AIVS gives the ISAC one page per vulnerability. The page says what the vulnerability is, whether you are affected, what to do, and how to check the fix worked. It also proves that you were told. The ISAC, its members and vendors write the page together.

The longer statement of the goal: AIVS is the platform an ISAC runs to manage intelligence across the whole life of a vulnerability. That life runs from a pre-CVE finding under embargo, often discovered by AI, through CVE issuance and enrichment, to the detection, mitigation, control and verification work defenders do.

**The first lane is pre-CVE early warning.** AI models have made vulnerability discovery cheap. Between the moment a firm finds a vulnerability and the moment a CVE (the public vulnerability identifier) is published, there is a window of days to months. During that window peers exposed to the same problem have no structured way to be warned. Nobody else covers this lane, so it stays at the front of the lifecycle. The rest of the lifecycle is added behind it.

**The page is the product.** Everything else answers three questions: who may write to the page, who may read it, and what record proves it was delivered.

**Two headline measures** are in the README from the start:
- **lead time versus NVD and CISA KEV**: how much earlier members knew. The plan calls this "the dues number".
- **share of advisories with something to do**: how often the page answers "what do we do".

Both are computed: each firm sees its own in its quarterly statement, and the ISAC sector figures withheld below k (`GET /api/v1/lead-time/sector`; "something to do" is readiness not `none`, SF-109). Supporting measures are analyst minutes per advisory, contributions per member (including breadth and repeat rate), the telemetry-back rate, and evidence packs produced. None of these supporting measures is collected yet.

**Who it serves**

| Who | What they need from AIVS |
|---|---|
| **The ISAC** (analysts, editors, membership staff, operators) | A review queue, editorial control over what reaches members, embargoes, proof of delivery, and monitoring of the platform itself. |
| **Large member firms** (for example a G-SIB fusion centre) | Confirmation, the delta from the public record, and raw objects delivered to their own threat-intelligence platform (TIP) by machine. |
| **Small and mid-size members** | Plain language: "tell me what to do". They sign in with a browser and SSO, not certificates. |
| **AppSec and product-security engineers** | "Does our code actually reach it?" as machine-readable exploitability conditions, an API and an OSV export (Phase N). |
| **Vendors** | A way to contribute fixes and workarounds and to take part in coordinated disclosure as a case party. Vendors get no special tier. |
| **Regulators and auditors** | Evidence packs a member can hand over, and a scoped, read-only audit role. |

**ISAC-in-a-box.** The ISAC deploys AIVS for its own members, or Aequora hosts a dedicated single-tenant instance for it. In both modes the ISAC holds the CA (certificate authority) root offline, and ISAC staff alone validate and distribute content. The code is Apache-2.0. Each instance serves one ISAC. Several ISACs would be served by federation between instances, never by a tenant column in a shared database.

---

## 2. Tenets

These principles come from the plan's Decisions table, CLAUDE.md §5–§6 and the design docs. Each one names the failure that produced it, so it survives a refactor.

**Fail closed, by allow-list.** Safety checks say "permit only this", never "deny only that". An early check exempted every environment except "production", so staging, which holds real embargoed intelligence, skipped every check. Only `dev` is relaxed now, and an unset environment defaults to the strict posture.

**Anything addressed by id answers 404, never 403.** If "exists but forbidden" looks different from "does not exist", the endpoint becomes an oracle that confirms which pre-CVE findings exist. Refusals that could confirm existence use one constant string, and tests compare response bodies byte for byte.

**The ISAC's editorial checkpoint is human-only.** Validating and distributing take a person with the `isac_editor` role, signed in with password and TOTP (a one-time code). No machine identity can validate or distribute, including the ISAC's own certificates. Whoever controls the CA can mint a certificate, and in hosted mode that would be the host.

**Attribution is the server's to assign, on every path.** The server rewrites `created_by_ref`, the STIX field naming who made an object. A member cannot file content under a peer's identity. Only an object's owner may publish a new version of it; everyone else references it.

**Members are anonymous to other members; the submitter is ISAC-only.** Ordinary reads hide the submitter of an anonymous submission. Naming one is a separate act ("reveal"), done only by an `isac_editor`, with a reason, and audited. Self-identifying structure, such as a sighting that names the submitter itself, is refused rather than stripped. Anonymity is the default on every path, fixed by an object's first version, and who filed what is held in a separate `attribution` schema that the member-facing database login cannot read at all (Phase P).

**Counts never name firms.** Any number shown to a member or a submitter is exact only when at least k organisations (k = 5) did the thing and at least k did not. This is two-sided suppression. Counts are published as periodic snapshots rather than read live, so one firm's change cannot be seen by comparing two reads.

**A member's posture is its own.** Whether a firm is affected, not affected or fixed is a VEX statement (VEX is a standard for saying whether a product is affected) visible to that firm alone. The ISAC and submitters see k-suppressed aggregates. Member counsel would not let an ISAC hold a per-firm "affected".

**Joining a group grants participation, not the archive.** Circle membership is an interval: it starts on joining and ends on leaving. A firm sees only what was distributed while it was a member. Suspension and quarantine are checked on each request and do not rewrite membership history.

**A stop button stops everything.** Pausing distribution hides content from readers. It also stops the embargo sweeper and the notification dispatcher, because a contentless "poll for X" still says that X exists.

**Embargoes are enforced on every read, not by a scheduler.** An embargoed object has a future visibility time, and every read compares that time to now. If the sweeper dies, nothing leaks early.

**Notifications carry no content.** Webhooks and digests say "poll to collect". They may also carry product names below RED and the titles of CLEAR and GREEN items in a digest.

**The ISAC reads a circle only by joining it, visibly.** No administrator bypasses circle membership. A membership list therefore means what it says.

**Validation rules live in one place.** Workflow rules sit in one transition function that the API, the portal and the TAXII inbox all go through. A rule placed in one route is a rule the other doors skip.

**A flag that is stored and shown must be enforced, or deleted.** A column, setting or model with no caller is a claim the system does not keep. Features land in the commit that gives them a caller and a test.

**Standards first.** STIX objects stay canonical, standards supply the vocabularies, and a new table exists only for a concept STIX lacks. AIVS never renames a standard's value, and every addition is marked "ours".

**Nothing cryptographic is ever committed.** Test certificates are generated at test time. The application never receives a private key. Stored ciphertext names its algorithm and key, so changing either is a re-wrap job, not a migration.

**Controlled AI models only.** Any AI assistance uses a local model or a private endpoint the ISAC controls. It never uses a public model API, because a prompt carrying embargoed content to a shared service is a disclosure. The one AI feature built is a shadow read: a model reads submissions below its provider's TLP ceiling and records typed findings for ISAC reviewers, deciding nothing (Phase O; off unless the deployment sets a provider).

**Give-to-get is decided against.** Access to intelligence is never tiered by how much a member contributes. That would expose competitors to a group-boycott claim and would cut off the smaller members who need the pool most. Participation is encouraged by making it cheap and by showing submitters what their contributions did.

**Telemetry back to the submitter is automatic.** A submitter sees reach, retrievals, acknowledgements and actions on its own submissions, all k-suppressed, with no analyst involved. The plan calls this "the reciprocity signal FS-ISAC never had".

**Nothing fails silently.** Every component reports its health by name on `/readyz`, exposes metrics, logs every decision with a correlation id, and raises an alert when it does not run.

---

## 3. Intel: what the system holds

**The model is STIX 2.1.** STIX is the standard format for threat intelligence. Intelligence is stored as STIX objects exactly as received, with a few columns pulled out for search. The object types in use are:
- `vulnerability`
- `course-of-action` (a fix, mitigation or workaround)
- `indicator` (a detection)
- `attack-pattern`
- `sighting`
- `opinion`
- `note`
- `grouping` (also used for requests for information, RFIs)
- `relationship`
- `report` (filed when a text document is finished; see §4)

**One canonical vulnerability, owned by the ISAC.** It exists from first disclosure, which may be a vendor advisory id or observed exploitation before any CVE. A CVE, a KEV entry or an NVD record attaches to it as a reference, never as a new object. Its `cve_status` moves through `pre-cve → requested → assigned → published`.

**Lanes.**
- **Pre-CVE lane.** A member's own finding: own product, own estate, or an AI system. Always human-reviewed and embargo-capable.
- **Public lane.** Contributions on public CVEs. Anyone may contribute defence intelligence about a vulnerability that is public. Before disclosure, only the vendor's own case or a coordinated disclosure is allowed. In a coordinated disclosure the vendor is recorded as a party by an ISAC editor and acknowledges the case, or a GOLD EAGLE/VINCE case id is attached. This "disclosure split" is a legal-risk control. It is checked against the state of the ISAC's record of the target, never against what the submitter claims.

**AIVS STIX extensions.**
- **Version 1.0** carries the pre-CVE facts: AI discovery method, scope, CVE status, affected products, CVSS v4 and embargo.
- **Version 2.0** adds the standard vocabularies:
  - SSVC decision points, EPSS and KEV fields on vulnerabilities;
  - CSAF remediation categories, a restart flag, action type, residual risk and a structured `validation_check` on courses of action;
  - runnable pattern types, telemetry sources and false-positive notes on indicators.
- **A provenance extension** records who at the ISAC reviewed an object. Version 1.1 also records the proposals a version took up; only the server writes it.
- **Members resolve them from the instance.** `GET /api/v1/stix/extension-definitions` serves the four definitions read-only, as a STIX bundle a TIP imports once.

**Indicators must expire.** Every inbound indicator states a `valid_until`: at most 90 days for a network address, two years for anything else. Expired indicators drop out of exports and readiness.

**Readiness ("what's available").** For remediation, mitigation, detection, validation and scoping, each vulnerability is `available`, `none_available`, `lapsed` or `unavailable`. `lapsed` means a claim is past its review date and is shown as "not confirmed since". Readiness is computed per caller from the objects that caller can see, and is never stored or sent over TAXII. A global value would reveal content the caller cannot see. The fifth group, `scoping`, asks: can you tell whether you are affected?

**Exploitability conditions (Phase N).** These are typed conditions saying exactly when a vulnerability can be exploited:
- a vulnerable function, file or module;
- an operating system or architecture;
- a configuration setting and its default;
- a version range;
- exposure.

Each condition says how to check it and which VEX justification applies if it does not hold. Conditions combine as all-of / any-of, and the system fails closed: no conditions means "assume affected", and sources that disagree mean the broadest reading wins.

**Postures.** A member's VEX statement per vulnerability has a status (`not_affected`, `affected`, `fixed`, `under_investigation`), a justification, impact and action statements, plus three fields of ours: `detection_deployed`, `validated_at` and an evidence note. It exports as OpenVEX. One-click posture defaults to `under_investigation`, never `affected`.

**Versioning and review.**
- A submission moves `draft → submitted → validated → distributed`, with `returned`, `withdrawn` and `superseded` as the other states. `returned` is the first pass sending a member's own filing back with what to change. In contribution terms, validated means accepted, withdrawn means rejected, a newer `modified` is a new version, and `revoked` is a retraction.
- An ISAC editor validates. The review queue groups submissions by source and orders them by SSVC-derived priority.
- An editor may bulk-validate a group, but a consequential change made by a machine (for example a lowered score) stops the whole group for human attention.
- **Fast lane:** a member's one-click, no-free-text response on an already-public object publishes at once.
- **Post-moderation:** a circle can let notes, opinions, sightings and RFIs publish on submit, with an editor able to revoke them afterwards.
- Everything pre-CVE, everything RED, and every vulnerability, course-of-action, indicator and attack-pattern still needs a human `validate`.
- **First pass.** When a submission is handed to the ISAC, deterministic checks (completeness, consistency, duplicates, scope) run within seconds and may return it with field-level wording; automation routes and annotates, never validates or deletes. A controlled model may read it in shadow alongside.
- **Amendments name their version.** An amendment of a draft states the version it was made from; a stale one is refused with 409, so two editors cannot silently overwrite each other.
- **Proposals.** A firm that received an object may propose values for a small allow-list of its fields (fixed versions, remediation). A proposal is never distributed and carries no objects; only the object's owner sees it besides the proposer and ISAC reviewers, and only the owner takes it up, by filing its own new version.

**Enrichment is a script.** The KEV enrichment script and the exploitability-condition import (`scripts/import-conditions.py`, from CVE 5.x and OSV records) run as the ISAC's automation identity and leave drafts that an editor sends on. AIVS has no background enrichment service. The stack's outbound connections are member webhooks plus, each opt-in per deployment, SMTP for digests, IMAPS for email intake, the controlled model endpoint, and the member SSO issuer.

**Reading depth.** The vulnerability page renders at three depths: `guided` (plain language, no STIX names), `standard`, and `technical` (raw STIX). The page opens from any id the vulnerability has: STIX id, CVE or vendor advisory id. A link pasted into a ticket keeps working after a CVE attaches.

---

## 4. Sharing

**Circles.** A circle is a named trust group, for example Section 9 or G-SIB. Each circle appears as a TAXII collection and has a TLP 2.0 floor. TLP, the Traffic Light Protocol, has the levels CLEAR, GREEN, AMBER, AMBER+STRICT and RED.
- **Membership.** Membership can be explicit or rule-based (by organisation type). It is held as non-overlapping intervals, and only the ISAC admits an organisation.
- **Vendor and coordination circles.** These are explicit-membership circles.
- **Sandbox circles.** These exist for testing a member's connection and count in no reported figure.

**TLP enforcement.**
- At distribution the server stamps the submission's TLP marking onto each object.
- A contribution must be at least as restrictive as anything it references.
- Member SSO sessions are capped at AMBER+STRICT and never read anything that was ever embargoed.
- The planned MSSP programme (managed security service providers) is capped at AMBER.
- Circle ceilings, as opposed to floors, are a Tier 2 idea.

**Embargoes.**
- An embargo is a future release instant, enforced on every read.
- An editor can extend or release early. Release times may not be backdated, because members' polling never looks backwards.
- Embargo policies are `timer`, `coordinated` and `manual`. A coordinated embargo names its vendor, which can say it is ready to publish; an editor then releases it, and a backstop date (30 days by default, a system admin's setting) releases it if nobody acts. The vendor's word releases nothing.

**Distribution.**
- One transaction covers the visibility rows, the state change and the audit record, so a member paging concurrently sees all of it or none.
- A single global lock orders publication. Every timestamp is stamped at the next millisecond, so TAXII `added_after` polling never skips a row.

**TAXII 2.1.**
- Members' existing TIPs connect with a certificate and a collection id. No bespoke client is needed.
- A TAXII inbox accepts STIX posted by a member, once an ISAC editor has opened that circle's inbox. Every inbox starts closed, and the switch is audited. Every post becomes an ordinary submission under a machine identity and goes to review.
- The `aivs` CLI (`enroll`, `whoami`, `collections`, `poll`, `submit`, `submissions`, `ack`, `receipts`) is a reference client.

**Notifications.**
- Contentless webhooks fire when content becomes visible: at distribution with no embargo, or at embargo release.
- A member chooses a cadence: immediate, hourly or daily. The hourly and daily options coalesce into a contentless digest by email or webhook.
- An editor can pin a canonical vulnerability as a sector event during a major incident.

**Receipts.**
- The server records `retrieved` when content is fetched over TAXII, the API or the portal. Members record `acknowledged` and `actioned` themselves.
- The ISAC cannot acknowledge on a member's behalf, because that would manufacture the member's own evidence.
- Firm-by-firm receipts are visible only to ISAC reviewers.

**Telemetry back to the submitter.** Reach, retrieved, acknowledged and actioned counts are k-suppressed and published as snapshots. A milestone notice fires at the first exact count. Aggregate posture outcomes and opinion counts are designed.

**Making sharing cheap.**
- One-click contributions on a page: "we see this too", "works / doesn't work", and posture.
- Analyst-proxy filing: an ISAC editor files for a member, and the member has 24 hours to confirm or withdraw.
- A sanitisation lint that offers redaction rather than rejection.
- A "what happens to this post" preview before submitting.

**Evidence and lead time.**
- **Member evidence pack:** content-hashed, per vulnerability, showing what reached the firm, when, its receipts, and its posture.
- **Lead-time statement:** each firm sees how early it knew compared with NVD and KEV, and how many of those pages said what to do. The ISAC sees only sector figures, withheld below k.

**Email to draft.** A member's person may email a finding to the ISAC's intake mailbox. The mailbox is pulled over verified TLS, never listened on. A message from a registered person, at an address in one of the firm's recorded mail domains, becomes a draft for that firm, and nothing moves until a person submits it in the portal, where the first pass reads it. Refused messages get no reply.

**Text documents.** Advisories and RFI responses are written as plain-text documents with immutable versions and comments, each sealed under the document's own key. A document's owner shares it by grant (an organisation or a person, view or edit, with an expiry), naming only firms it shares an active circle with, found by the firm's sharing code or a picker as the deployment chooses. Finishing a document closes every outside grant and files a STIX `report` through the ordinary pipeline; from then on whoever may read the report may read the body. Comments name their author only as far as the reader may already know who holds the document: the owner's editors see every firm and person, other readers see the owner and themselves by name and any other firm as a per-document "Reader N" (SF-106).

**Search.** Members search the content they may read and nothing else: only each object's latest visible version, revoked objects skipped, with no totals, ranking or snippets that could describe what they cannot see.

---

## 5. Standards

Rule: adopt each standard's vocabulary verbatim, add only where nothing exists, and mark additions as "ours".

| Standard | How AIVS uses it | Status |
|---|---|---|
| **STIX 2.1** | The canonical model; every intelligence object, plus AIVS extensions 1.0/2.0 and provenance | Built |
| **TAXII 2.1** | Delivery to members' TIPs; inbox for member contributions | Built (inbox built; polling members' own TAXII servers planned, unscheduled) |
| **TLP 2.0** | Circle floors, object markings, session ceilings | Built (MSSP ceiling planned, K) |
| **CVE / CVE 5.x** | Ids as references; `cve_status` for the pre-CVE phase (ours); 5.x `affected[]` details for exploitability | Built (5.x and OSV details imported by `scripts/import-conditions.py`) |
| **NVD** | References on the canonical object; our values kept beside NVD's, with `isac_assessment` (confirms, adds, contradicts) | References and assessment built; future NVD record types attach without a model change |
| **CWE** | Ids as references; used in duplicate detection | Built |
| **CVSS** | v4 and v3.x vector strings | Built |
| **SSVC** | CISA decision points on vulnerabilities; coordinator tree sets default review priority | Built (per-member deployer tree is Tier 2) |
| **EPSS** | FIRST's score, percentile and date fields | Fields built; enrichment deferred until an analyst asks |
| **CISA KEV** | Listing fields; KEV enrichment script; lead-time baseline | Built |
| **CSAF 2.0** | Remediation category and restart vocabulary on courses of action | Vocabularies built; CSAF advisory export and vendor CSAF ingest Tier 2 |
| **VEX / OpenVEX** | Member posture statements; OpenVEX export | Built (CSAF VEX export not yet) |
| **CPE / purl / vers** | Affected products and version ranges; free-text versions refused | Built |
| **ATT&CK / CAPEC** | Ids on attack patterns, format-checked | Built (fraud typology Tier 2) |
| **OSV / GHSA** | Vulnerable symbols for exploitability; OSV JSON export | OSV import and export built; GHSA planned |
| **Sigma / YARA / Snort / Suricata (+ KQL, SPL)** | Indicator pattern types; CSV IoC pack | Built; Sigma conversion per SIEM dialect blocked (every pySigma release depends on a package with an open, unfixed advisory) |
| **OIDC** | Member sign-in through the ISAC's IdP, with second factor | Built (member tenant, Phase M); staff tenant and passkeys designed |
| **SCIM 2.0** | Deprovisioning from the ISAC's member directory: Entra ID or Okta turns a person off | Built, deprovision-only by decision (Q46); creation stays with first sign-in |
| **OCSF, CEF, RFC 5424 syslog over TLS** | Platform detection alerts and log forwarding to the ISAC's SIEM or MSP | Built |
| **OpenTelemetry / Prometheus** | `/metrics` | Built |
| **CycloneDX 1.6** | Reproducible SBOM; image scan for the OS layer | Built; cryptographic bill of materials (CBOM) planned |
| **ML-KEM hybrid TLS (X25519MLKEM768)** | Post-quantum key exchange offered first by the proxy | Built in config and pinned by test; end-to-end negotiation test planned |
| **Fraud typologies (UK Finance/PSR, IC3), §314(b)** | Fraud TTP and entity lanes | Tier 2, designed only |

---

## 6. Roles

### ISAC staff (human, portal session with password + TOTP over a certificate-bound path)

Roles are held as a set, and none implies another. A small ISAC may give one person several roles; a large one will not.

| Role | May | May not |
|---|---|---|
| `isac_analyst` | Work the review queue; see every submission's record and receipts; assign; recommend; draft an ISAC filing | Validate, distribute, set embargoes, reveal; submit, amend or withdraw the ISAC's own filings, including by one-click |
| `isac_editor` | Every verb on the ISAC's own filings (no certificate alone holds them); validate, distribute (including bulk), set, extend or release embargoes; open a circle's TAXII inbox; create circles and set floors; reveal an anonymous submitter (with reason, audited); pause or resume distribution; quarantine or reconnect; post-moderation; proxy filing; sector events | Read a circle's feed without visibly joining it; acknowledge for a member |
| `isac_membership` | Enrol, activate, suspend, offboard; legal holds; circle rosters; register and revoke any certificate; quarantine or reconnect; record a firm's mail domains and decide the changes Salesforce proposes; map a firm to its directory group and its Salesforce Account; status page | **Read any submission** |
| `system_admin` | Run the instance: operators, settings, status page; pause; quarantine | Any editorial verb (it used to hold all of them) |
| `auditor` | Read the audit trail and receipts as a hash-chained cursor stream a SIEM can poll; instance-wide at the ISAC, own-organisation at a member | Anything else; it is held alone and must have an end date |

### Member side

| Role | May | May not |
|---|---|---|
| `analyst` | Draft and submit; read its circles; one-click responses; acknowledge; see its own submissions' telemetry; write and share text documents; propose values on objects it received | Administer its organisation |
| `org_admin` | Everything an analyst can; manage its own organisation's certificates, webhooks and sharing code; self-quarantine ("we are compromised, cut us off") | Reconnect itself; act on another organisation |
| Circle role `member` / `contributor` | Read / read and contribute in a given circle | Admit anyone to the circle |

**Organisation types**

| Type | Role in the system |
|---|---|
| `gsib`, `section9`, `crit_infra` | Sector members; the only types a membership rule admits |
| `admin` | The hosting ISAC; holds no machine authority |
| `vendor` | Ordinary access rules; added to circles by name |
| `government` | Explicit membership only; a receipts policy comes before the first enrolment |
| `researcher` | Contributes under terms of contribution; never reads a circle |
| `automation` | The ISAC's own machine identity, for example KEV enrichment; files for review; never reads a circle |
| `service_provider` | MSSPs; planned for Phase K |

**Machine identities.** Machine collectors authenticate with mutual TLS. Identity is the SHA-256 fingerprint of the client certificate, computed by the application, and the certificate must be issued directly by the ISAC's pinned CA. Revocation takes effect on the next request.
- A member's certificate reads its circles, files submissions and records receipts.
- A member's certificate cannot administer its own organisation, because org administration is a human action.
- The automation identity's submissions are marked `system`. This puts consequential changes in front of a human editor.
- **SSO member sessions** (people at member firms) get the member analyst's routes, capped at AMBER+STRICT. They never get an ISAC staff role.

---

## 7. Security and privacy posture

**Main protections**

**Identity**
- mTLS for machines, ISAC staff and anything RED, with a pinned issuing CA.
- Member people sign in with the ISAC's SSO and a second factor on a separate, opt-in public listener. That listener serves only member portal routes: no API, no TAXII, no admin.
- Sessions store only token hashes.

**Authorization**
- One policy module decides every authorization question, deny by default.
- A test matrix sends 18 kinds of caller to every route class and fails if a role gains or loses a power.

**Audit and proof**
- An append-only audit trail and workflow history, enforced by database triggers and grants, not by convention.
- Receipts as proof of delivery.

**Incident levers**
- Pause distribution: one switch that hides content and stops announcements.
- Quarantine an organisation: an incident pause. Every credential is refused while the membership stays open. Reconnecting requires rotated certificates and an ISAC decision on the missed backlog.
- Offboarding: deletes operational rows, keeps evidence and content, ends credentials, closes memberships and pseudonymises people. A legal hold overrides the deletion.

**Detections on the platform itself**
- The rules cover bulk retrieval, bursts of 404s, authentication, login and TOTP failures, unusual auditor reads and an auditor outside the audit stream, contribution floods, posture-export and evidence-pack bursts, an editor's first distribution to a circle, anonymity reveals, filer and owner-tag mismatches, a pause, a bootstrap, an offboarding or quarantine, an unavailable signing key, and degraded components (`services/detections.py`).
- Alerts go out as contentless webhooks, OCSF and CEF.

**Secrets and cryptography**
- Secrets are sealed at rest with a named, rotatable algorithm and key. The key-encryption key is read from a `0600` file, never from the environment.
- Hybrid post-quantum TLS key exchange is offered first, against "harvest now, decrypt later".
- The certificate tooling is algorithm-agile for a later move to ML-DSA signatures.

**Supply chain**
- Locked and audited dependencies, a reproducible SBOM, actions pinned by SHA and images by digest, and secret scanning before every commit.
- Mutation proofs: each security fix is re-applied as a patch, and its tests must turn red.

**Residual limits the docs admit**
- A PostgreSQL superuser can drop the append-only triggers. Separating database and application administration is an organisational control, not a technical one.
- A submitter's claim of discovery scope cannot be verified. The controls are review, contract and reviewer training.
- A stolen but valid certificate looks like its owner. Detection catches heavy readers only.
- The instance concentrates embargoed vulnerabilities affecting systemically important firms. Operational discipline at the host is a larger risk than the code.
- STIX content (`stix_objects.raw`) is not encrypted by the application. It relies on volume and backup encryption; BYOK is deferred. Text documents are sealed by the application, but under keys the server holds, so this protects backups and database readers, not against the host.
- Anyone inside the container network who holds the proxy shared secret can forge any identity.
- A member browser taken over reads that firm's AMBER+STRICT content until the session ends, because IdP back-channel logout is not built. The ISAC's member IdP tenant is in the trusted base.
- Anonymity cannot sanitise free text, and exports cannot be recalled once downloaded.
- A member can poison the corpus with plausible false findings. Only reviewer judgement stops it.

---

## 8. Where it stands and what's next

**Build order:** A → B → C → D → E → M → F → H → P → N → O → G → I → K → L. Everything up to I is built; K and the rest of L remain.

**Built**

| Phase | What it delivered |
|---|---|
| A | Stabilise: open findings closed, quarantine, pause, detections, status page, role split, PQ TLS |
| B | CI on GitHub |
| C | Refactor, then complexity gates |
| D | Restated goal, reserved disclosure scopes, intel model and requirement docs |
| E | Contributions on public CVEs: canonical page, readiness, disclosure split, vendor coordination circles, one-click, fast lane and post-moderation, TAXII inbox, proxy filing, KEV enrichment, telemetry |
| M | Member SSO over ordinary TLS; just-in-time provisioning can be switched off per deployment |
| F | Reading depth, print, IoC pack, lead time; Sigma conversion blocked |
| H | VEX posture and OpenVEX export, evidence pack, auditor role, offboarding and legal hold, notification cadence and digest, sector events, connection health, sandbox circles |
| P | Anonymous to members by default on every door; the anonymity choice fixed by an object's first version; who filed what held in a separate `attribution` schema, with keyed owner tags, that the member-facing database login cannot query; staff and member database logins |
| N | Exploitability conditions on `note`s, a computed per-caller view, an API, the condition import script and OSV export; posture pre-fill as a suggestion only |
| O | First-pass triage within seconds with field-level returns; controlled-model reads in shadow; email-to-draft; automation's filings left as drafts for an editor |
| G | The repository is public on GitHub, done ahead of its place in the order |
| I | Text documents with immutable sealed versions, comments, document-only grants with expiry and sharing codes; finishing files a STIX `report`; versioned amendments (409 when stale) and proposals on received objects |
| — | Search over what the caller may read (SF-11) |
| — | A member firm's people managed in the app: its org admin or ISAC membership staff invite analysts, admins and auditors, who enrol themselves with a one-time code on their firm's certificate; deactivation ends their sessions (SF-110) |
| — | Row-level security on the member login, on a claim the app signs per transaction: SQL there reads only the acting firm's content (objects, distributions, filings and embargoes; Q54, SF-112, R32 narrowed) |
| — | Coordinated embargoes: the editor names the vendor; the vendor says it is ready, which alerts the editors and releases nothing; an editor releases from the API or portal, or a backstop (30 days by default, a system admin's setting) does (Q53, SF-111; R47 closed) |
| — | The STIX extension definitions served for members' TIPs to import (SF-107; schema URLs still placeholders, R55); the 90-day address rule applied to Sigma, Snort, Suricata, KQL and SPL rules as well as STIX patterns (SF-46) |

**Remaining, in order**

| Phase | One line |
|---|---|
| **K** | Approved-MSSP programme: ISAC-admitted, two-party delegation, one provider certificate per member it acts for, capped at AMBER, never STRICT or RED, no bulk export. |
| **L** | Directory integration, the rest of it: mapping a firm to its directory group is built (SF-65), and so is reading members' mail domains from Salesforce, proposed hourly and approved by membership staff (Q44, SF-105), and so is deprovisioning over SCIM from the member directory (Q46, SF-108). Left, each until a pilot ISAC asks (Q46): directory groups as a membership source for circles (never the admission authority); the staff issuer, with roles derived by an ISAC-owned mapping and `system_admin` never granted by a claim alone. Back-channel logout is not built, by decision. |

**Tier 2: designed, built when a member asks**
- Real-time co-editing (Yjs, per-message authorisation, encrypted update log).
- AI assist beyond triage: extraction, deduplication suggestions, drafting the guided depth, Q&A with visibility applied before retrieval.
- Vendor CSAF ingest.
- A technology registry with exposure matching and per-member SSVC.
- Pages per job function (CISO, vulnerability-management lead, fusion lead).
- CSAF, DOCX and MISP exporters.
- Uploads with malware scanning.
- Academic research access.
- Fraud lanes: TTPs, and separately the PII-bearing entities under §314(b).
- BYOK sealed content, with a hybrid post-quantum key wrap.
- Polling members' own TAXII servers.
- Federation between instances, private set intersection for cross-ISAC correlation, passkeys, image signing, and the GOLD EAGLE/VINCE CVE handoff.

**Owned roadmap items outside the tiers**
- A KMS phase before the first production member.
- An external penetration test before the first production member.
- An "instance compromised" tabletop exercise.
- The member TPRM (third-party risk) package: drafted in `tprm-package.md`, with its open items (pen test, KMS, unproved targets) stated; kept current as phases land.

**Phase 0, the pilot, is still Mike's to decide.** Open choices are which ISAC (possibly one Mike creates), ten members across tiers, one vendor, and a counsel gate. Three designed experiments test the levers on contribution: cost, pull and feedback speed. At pilot size, k = 5 suppression leaves counts mostly dormant until about 20 members.

---

### Open points

1. **The extension schema URLs are placeholders.** They name `schemas.aivs.example` until the project's permanent schema domain is chosen, which must happen before the first production instance (threat model R55).
2. **Nothing is proved at production scale.** The performance and recovery figures are targets without tests (`non-functional-requirements.md`, "Targets").
