# Design note: confining the member login to one firm's content (R32)

Status: decided (Mike, Q54, 2026-12-02): option 1, before the first production
member. Being built in phases; "How it is built" below is the design, and says
what each phase covers as it lands.

## The gap

Every member firm's requests run on one database login, the member login.
Phase P took from it everything that says who filed what, and slices 3c to 3g
took most writes. What it can still do is read content: `stix_objects.raw`,
every circle's, embargoed and RED included. Visibility is a clause each query
adds (`policy.distribution_visibility_clause`), not a grant. So a single SQL
injection anywhere on the member path reads the whole instance (threat model
R32, Medium).

No such injection is known. Every query is built by SQLAlchemy with bound
parameters, Semgrep and Bandit run on every change, and raw SQL is rare and
reviewed. R32 is about what the second line of defence would be if the first
failed, and today there is none for content.

## What would have to hold

SQL injected on a member's request reads at most what that member may read:
its circles' content, within their membership intervals, released.

## Options

**1. Row-level security on a claim only the application can make
(recommended).** Content tables get row-level security policies that apply
the visibility rule against "the organisation this transaction acts for".
That organisation comes from a `SECURITY DEFINER` function,
`aivs.act_for(claim)`, which the application calls first in every member
transaction with a short-lived claim it signs (organisation, transaction id,
expiry) under a key held in a table only the function's owner can read. The
function records the organisation for the current transaction; the policies
read it through a second definer function. Injected SQL runs inside a
transaction already bound to its own firm and cannot rebind it without a
signature it cannot make.
- Cost: the visibility rule exists twice (the query clause and the policy) and
  needs a test pinning them, as the extension schemas are pinned. Policy
  evaluation adds cost to every content read; NFR-P2 has to be measured with
  it on. Background jobs and the staff login bypass the policies by design and
  are unaffected.
- A plain session variable (`SET aivs.org_id`) instead of a signed claim would
  be simpler and worthless: injected SQL can set it too.

**2. One database login per member firm.** RLS keyed on `current_user`.
Strongest separation, but every firm needs its own pooled connections and its
own credentials to rotate: about 250 logins at NFR-P1's size, and a
connection count Postgres on one host does not carry well.

**3. Content readable only through definer functions.** The member login
loses SELECT on content tables; every read goes through functions that take
the signed claim. Same strength as option 1, but every TAXII and page query
is rewritten as a function, which moves most of the read path into SQL.

**4. Accept R32 and say so.** Keep it as a recorded residual, with SQL
injection prevented by construction (ORM, bound parameters, SAST) and the
penetration test asked to probe for it.

## Recommendation

Option 1, before the first production member, phased: content tables first
(`stix_objects`, `distributions`), then the rest of what the member login can
read. It closes R32 to "a member's own content" at a cost measured, not
guessed, once the load fixture exists (NFR-P2). Option 4 is the honest
fallback if the pilot comes before the work.

## How it is built (option 1)

**The claim.** Every transaction on the member login, for a caller whose
organisation is active, starts by setting the transaction-local setting
`aivs.claim` to `v1|<org id>|<backend pid>|<expiry>|<mac>`, the MAC an
HMAC-SHA256 under a key that lives in the database (`aivs_guard.claim_key`,
32 random bytes made by the migration, kept with its HMAC pads so the check
needs only the built-in `sha256`, no extension). The member login cannot read the key;
the staff login reads it through a definer function, once per process, and the
application signs with it. A plain setting can be set by injected SQL, which
is why the setting holds a signed claim rather than an organisation id: the
injected SQL can set any value, and only a value the application signed
verifies.

- **Bound to its connection.** The backend pid in the claim must be the
  connection's own, so a claim seen on one connection is no use on another.
- **Short-lived.** The expiry is checked against the database's clock
  (`now()`), so a claim outlives its transaction by minutes at most. An
  application clock far enough off the database's makes every claim fail:
  the member path then reads nothing, which is the safe direction.
- **Per transaction.** `SET LOCAL` semantics: a commit ends the claim, and
  the next transaction sets its own, so a pooled connection carries no claim
  from one firm's request into another's.

`aivs_guard.acting_org()` verifies the claim and returns the organisation, or
NULL; every policy compares against it, so an unsigned, expired, foreign or
absent claim reads nothing.

**What a firm owns, without saying who filed what.** Phase P keeps who filed
which submission away from the member login: it may insert into
`attribution.submitters` and read nothing there. A policy still has to let a
firm read its own drafts. `aivs_guard.own_submissions()`, a definer
function, returns the acting organisation's own filings, read from
`attribution.submitters` itself, and nothing about anyone else's: a firm
learns only what it filed, which it knows, so it links no other firm's
filings together and names no filer. It is a set rather than a per-row
question so the planner computes it once per query and hashes it; a function
asked per row would verify the claim once per row. A row cannot be planted on
another firm's submission: one row per submission, made in the filing's own
transaction.

**The policies**, on the member login only (the staff login has a policy that
admits every row; background jobs run on it):

- `stix_objects`, read: distributed into a circle the acting organisation is
  a member of, inside one of its membership intervals, and released
  (`date_added <= now()`); or in a submission it owns. Insert: only into a
  submission it owns.
- `distributions`, read: the same two conditions, for the row itself.
- `submissions`, read: a filing one of whose distributions the acting
  organisation may read, or its own. Insert: only its own, so the filer is
  recorded first (`attribution.record_filing`), under a foreign key checked at
  commit; the insert's read back of its defaults is held to the read policy
  too, and would refuse the row otherwise.
- `embargoes`, read: an embargo on a filing the acting organisation may read,
  or on its own, or one that names it as the coordinating vendor. The vendor
  reads the embargo and not the filing: it is told by id that a release waits
  for it (SF-111).

They are a coarser bound than the application's clause: no TLP ceiling, no
pause, no submission state. The application's clause still decides what a
request shows; the policies decide what SQL on the member path can reach at
all. A test pins the two together so they cannot disagree about the circle
and interval rule.

**Phases.** 1 (built): the guard and the two content tables. 2 (built):
`submissions` and `embargoes`, whose titles, summaries and coordination notes
are content too.

**Not under the guard, by decision (Mike, 2026-12-05).** Some of a member's
requests run on the staff login on purpose. These are the five modules that
`tests/unit/test_staff_session_reach.py` admits by name: documents, the
member staff reads and writes, proposals, and one attribution lookup. The
staff login reads every row, so the policies do not bound them. Each is a
fixed set of queries with bound parameters, keyed on the authenticated
caller, so the residual is an injection inside one of those modules, not
anywhere on the member path. Putting documents under the guard would need a
claim that names the person as well as the firm, because a draft is its
author's and a grant can name one person. It would also need member-login
grants on the five document tables, and policies for authors and for open
grants. That waits until the penetration test or a pilot asks for it (R32).

What the member login still reads of every firm, and why it is not content:
`circles`, `taxii_collections` and `sector_events` (the ISAC's own structure),
`organizations` and `client_certificates` (the directory and the identity of
record, read before the caller is known), `circle_memberships` (which firm
sits in which circle, R26), and `instance_controls`.
