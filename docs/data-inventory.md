# Data inventory

Every table the application stores, the class of data it holds, and what that
class means for protection and retention. A member's third-party-risk review
asks for this; it is also the input to offboarding. A test
(`tests/unit/test_data_inventory.py`) fails when a mapped table is missing from
the table below, or is listed under a class not defined here. A new table
therefore cannot land unclassified.

## Classes

"Volume and backup encryption" below is a deployment requirement
(`deployment-topology.md`), not something the application does or can verify.
What the application adds is named per class.

| Class | Means | At rest today | When a member leaves |
| --- | --- | --- | --- |
| `content` | Intelligence: what was shared, and the free text around it. | Volume and backup encryption. Document bodies and comments are also sealed by the application, each document under its own key, which is sealed under the key-encryption key (Phase I); the server can still open them. The application reads content, because analytics depend on that (BYOK is an option, deferred; `encryption-design.md`). | **Kept.** Other members received it, and the record of what was shared is the evidence. |
| `pii` | Identifies a person. | Volume and backup encryption. Credentials within it are hashed (passwords, Argon2id) or sealed (TOTP seeds, `auth/secretbox.py`). | **Pseudonymised**: identifying fields scrubbed, the row id kept so the audit trail still resolves. When its organisation is offboarded (`services/offboarding.py`, SF-72). A single person who leaves an organisation that stays is only deactivated today. |
| `evidence` | The record of who could see what, when, and what they did. | Volume and backup encryption. `audit_log`, `submission_transitions`, `audit_stream_modes`, `attribution.submitters`, `model_reads`, `document_versions`, `document_comments`, `document_reads` and `acknowledgments` are append-only, enforced by trigger. | **Kept.** Deleting it would destroy the "we warned member X" proof (runbook §8). |
| `operational` | Needed to run the service, and worth nothing once the relationship ends. | Volume and backup encryption. Webhook signing keys are sealed. | **Deleted** when the organisation is offboarded (`services/offboarding.py`, SF-72), except postures under a legal hold, which go when the hold is lifted. |

Some evidence rows hold personal data incidentally. `audit_log` records the
source IP address of each request and the operator id behind each human
action. The class names the row's purpose, which is what decides its
retention. The incidental personal data is why pseudonymisation keeps ids
rather than deleting rows.

## Tables

| Table | Class | Holds |
| --- | --- | --- |
| `stix_objects` | content | Every STIX object submitted, as received (`raw`) plus indexed fields, and `owner_token`: which owner the version counts as, `'isac'` or an HMAC of the owner and the object id under the attribution key (SF-90). It names nobody and matches across no two ids. |
| `submissions` | content | A member's filing: title, summary, TLP, scope, workflow state, its `kind` (content or a proposal, SF-103) and its `version`, which an amendment must name or be refused as stale (SF-102). And `owner_tag`, an HMAC of the filer and the submission id under the attribution key (below; SF-90): how the member path asks "is this mine?" without reading `attribution`. It names nobody, matches across no two submissions, and cannot be computed or reversed without the key. |
| `submission_proposals` | content | What a proposal proposes (SF-103): the target object's id, the version it was made against, the target's owner token (how the owner finds it without reading who filed the object), the proposed `{path: value}`, and its outcome. One row per proposal submission, kept with it like any filing. |
| `embargoes` | content | Release policy and time, free-text coordination notes, and for a coordinated embargo the vendor organisation named and when it said it was ready. |
| `distributions` | evidence | Which object became visible to which circle, and from when (`date_added`). |
| `submission_transitions` | evidence | Every workflow state change, by whom and when. Append-only. |
| `attribution.submitters` | evidence | Who filed each submission (Phase P): the organisation, the person who filed it in its name, and for a proxy filing the ISAC analyst and the SHA-256 of the member's consent. ISAC-only and treated as TLP:RED; held in its own schema so a database role can be refused all of it, and read only through `services/attribution.py`. Append-only, enforced by trigger: re-attributing a filing after the fact is what must not be possible. Kept under a legal hold like any evidence. |
| `submission_triage` | evidence | What the first pass found each time a submission was handed to the ISAC, and whether it returned it (Phase O): finding codes, field paths and the member-facing wording, never anything from another member. The record of what the ISAC told a member and of every automated return. |
| `model_reads` | evidence | What a model said about a submission in shadow (Phase O slice 4, SF-96): the provider, model, prompt template and content marking, the outcome (typed findings, none, a failed reply, an error, or skipped as above the provider's ceiling or over the allowance), and typed suggested values only -- never prose. Shown to ISAC reviewers only; holds no organisation, so it links a submission to a reading, never to its filer. Append-only, enforced by trigger: it is how a bad model release is found and its findings set aside. |
| `documents` | content | A text document's metadata (Phase I): its owner organisation, author, state, TLP, title and abstract in plaintext, its own key sealed under the instance key, and once finished, the report its finish filed and the version that report links (SF-101). The body is not here. Read only on the staff login, by the document's author and its grantees, and once finished by whoever may read the report it filed (SF-101); the member login holds nothing on it. When its owner leaves, the document is archived and kept, like any content its grantees received. |
| `document_versions` | content | Each saved body, sealed under the document's key and bound to its row, with the SHA-256 of the plaintext. Append-only, enforced by trigger. Plain text: no stored markup. |
| `document_comments` | content | Comments on a version, sealed under the document's key and bound to their row; kept after the commenter's grant ends, their author pseudonymised with the rest of a leaving organisation's people. Append-only: a retraction would be a new row. |
| `document_grants` | evidence | Who could read or edit which document, from when, until when or until revoked, and who granted it. Never deleted: a grant is closed (by its owner, by finishing, or `offboarded` when either side leaves), so the record of who could see the document survives. |
| `document_reads` | evidence | A receipt for every read of a document: which version, by which organisation and person, when. Append-only, enforced by trigger. |
| `org_sharing_codes` | operational | The SHA-256 of each firm's document sharing code, when it was last rotated and by whom. The code is how another firm's document names this one, so it is the firm's consent to be found; the code itself is shown once, to the org admin who rotated it, and never stored. Deleted when the firm is offboarded. |
| `org_mail_domains` | operational | Each member's mail domains, as ISAC membership staff recorded them, when and by whom (Q41). An address counts for an organisation, at the email intake and at a first SSO sign-in, only in one of its domains. No person's address is kept here. Deleted when the firm is offboarded, so the domain can be recorded for another member. |
| `mail_domain_changes` | operational | Changes to members' mail domains that the hourly Salesforce sync proposed (Q44): the domain, add or remove, and whether it is pending, a conflict (listed for two members), approved, rejected or withdrawn, with when and by whom it was decided. No person's address is kept here. Deleted when the firm is offboarded, with its domains; who decided what stays in the audit log. |
| `acknowledgments` | evidence | Receipts: retrieved, acknowledged, actioned, per organisation. |
| `audit_log` | evidence | Every security-relevant decision. Append-only. |
| `audit_stream_modes` | evidence | Each choice of what the audit stream serves of its own reading, and who made it. Append-only: the stream judges each read by the mode in force when it was written. |
| `circle_memberships` | evidence | Membership *intervals*, which decide what an organisation could ever have seen. |
| `organizations` | evidence | The member record: name, type, status, STIX identity, the ISAC directory group its people sign in through, the Salesforce Account its mail domains are read from (cleared at offboarding), and any legal hold with its reason. Referenced by every receipt. Its contact email is cleared at offboarding; its name is kept, because evidence names who it is about. It also holds the organisation's notification cadence and digest mailbox (a routing address the member chose); the mailbox is cleared at offboarding, like the contact email. |
| `client_certificates` | evidence | Certificate fingerprint, the identity of record for every machine request; status and validity. No private key, ever. |
| `operators` | pii | People: email, display name, roles, password hash (absent for a person who signs in only through the ISAC's IdP), sealed TOTP seed, lockout state, and the federated identity (IdP issuer and subject) they sign in as, when the member directory turned them off over SCIM (cleared when it turns them back on, and at offboarding), the depth their vulnerability pages open at (a rendering preference, which grants nothing), and, for an auditor, the date its access ends; and, until an invited person enrols, the SHA-256 of their one-time enrolment code and when it expires (both cleared at enrolment and at deactivation). |
| `portal_sessions` | operational | Signed-in sessions: token hash, source IP, user agent, expiry, and either the bound certificate or, for an SSO session, the IdP issuer and subject, a device-cookie hash and the IdP's `amr` (how the person authenticated). |
| `circles` | operational | Sharing-group definitions and their TLP floors and membership rules, and whether a circle is a sandbox (its content counts in no reported figure). |
| `taxii_collections` | operational | The TAXII view onto each circle. |
| `taxii_status` | operational | TAXII status resources for submissions over TAXII. |
| `webhooks` | operational | A member's notification endpoints and sealed signing keys. |
| `webhook_deliveries` | operational | The outbound notification queue. Contentless payloads, plus affected product names below RED, and in a digest the titles of CLEAR and GREEN items. |
| `sector_events` | operational | Which of the ISAC's canonical vulnerabilities is pinned as a sector event, by whom and when, and when it closed. |
| `pending_notices` | operational | Visibility notices held for an organisation's next hourly or daily digest, one per subject. Deleted when the digest is queued. |
| `email_deliveries` | operational | The digest email queue: the member's digest mailbox, and the contentless digest text. |
| `inbound_emails` | evidence | One row per message read from the email-to-draft mailbox: its SHA-256, when, accepted or refused with a reason code, and (once the sender is known) the organisation and operator. No subject, body or address: the message stays in the ISAC's mailbox, moved to the accepted or refused folder, and an accepted one's text is in the draft it made. Evidence, not operational: it is the record of what arrived and how it was decided, as the mailbox the message stays in is, so it is kept when a member leaves; the operator it names is pseudonymised with the rest of the member's people. |
| `aivs_guard.claim_key` | operational | The key member transactions' claims are signed with (R32), and its HMAC pads. One row, made by the migration; the member login cannot read it, the staff login only through `aivs_guard.claim_signing_key()`. In backups like everything else; replaced by hand (runbook §10). |
| `instance_controls` | operational | The instance-wide pause switch and who pressed it, and the default backstop for a coordinated embargo. |
| `submission_milestones` | operational | Which telemetry milestones a submitter has been told about, so each is announced once. |
| `count_snapshots` | operational | The k-anonymous counts last published per vulnerability (members' posture statuses) and per distributed submission (who could retrieve it, and the receipt types each holds), kept as each counted organisation's contribution so the next publication can be compared firm by firm. Never served as such; readers get only suppressed counts. An offboarded organisation is removed from every one. |
| `detection_state` | operational | When each detection finding was last raised, so it raises once per window. Keyed by an id (organisation, operator, webhook, component) or a source address, never content. **Kept** when a member is offboarded, the one operational exception: it is the detector's memory, and deleting it would raise the offboarding's own alert again. Each row is overwritten or outlives its window harmlessly. |
| `org_postures` | operational | A member's own VEX statement per vulnerability: status, justification, impact and action statements, products, detection deployed, when it was validated, and its own evidence note. The statements are the member's prose about its estate. Read and written by that member alone; the ISAC sees counts suppressed below k (SF-70). Deleted when the member is offboarded, unless a legal hold keeps it (`services/offboarding.py`). |

## Keys held outside the database

Not stored by the application, and listed because what they protect is.

| Key | Protects | Held | When lost |
| --- | --- | --- | --- |
| Key-encryption key (`AIVS_SECRET_ENCRYPTION_KEY_FILE`) | The sealed TOTP seeds, webhook signing keys, and every document's key -- so through them, every document body and comment. | A `0600` file on the app host, backed up apart from the database. | Every operator re-enrols their second factor; every member re-registers its webhook; and every document's whole history is unreadable, with no recovery (`services/documents.py`). |
| Attribution key (`AIVS_ATTRIBUTION_KEY_FILE`) | Who filed what, against a reader with SQL alone: the owner tags and owner tokens are HMACs under it (SF-90). Held together with a database dump, it recovers the whole mapping, anonymous filers included. | A `0600` file on the app host and the migrate step, a different key from the one above, kept apart from database backups. | Nothing: a rekey under a new key recomputes every value from the mapping (runbook §7.4a). |
