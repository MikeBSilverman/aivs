# Design note: confining the member login to one firm's content (R32)

Status: decision pending (Q54). Nothing here is built.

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
