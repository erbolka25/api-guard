# Security Architecture — API Guard

- **Version:** 0.1 (Phase 3a: workspaces, memberships, the permission matrix)
- **Date:** 2026-12-02
- **Standards:** OWASP API Security Top 10 (2023), OWASP ASVS 5.0

This document describes **how authorization works** in this API. Threats are in
[THREAT_MODEL.md](THREAT_MODEL.md); the control-to-standard mapping is in
[OWASP_MAPPING.md](OWASP_MAPPING.md). Nothing here is aspirational — every control described is
implemented and has a passing test named next to it.

> **The tables in §2 are checked against the code by a test.**
> `tests/unit/test_security_architecture_doc.py` parses the tables below out of this Markdown
> file and asserts they match `app/core/permissions.py` exactly. A matrix edited in the code and
> not here is a failing test, and so is the reverse. That matters more than it sounds: a security
> document that drifts is worse than no document, because people act on it. Regenerate with
> `.venv\Scripts\python.exe -m app.scripts.render_permissions --write`.

---

## 1. The shape of the authorization model

```
User ──1:N── WorkspaceMembership ──N:1── Workspace ──1:N── Note (Phase 3b)
                      │
                      └── role: owner | admin | member
```

Four properties, in the order they are applied to a request:

1. **Authentication** resolves a bearer token to a `User`, in exactly one place
   (`app/api/deps.py::get_current_caller`). Every rejection is byte-identical (decision D6).
2. **Membership resolution** turns *(user, workspace_id)* into a role, in exactly one place
   (`app/services/authorization_service.py::get_membership_or_404`). A non-member is
   indistinguishable from a non-existent workspace.
3. **The permission matrix** answers *(role, action) → allow/deny*, as a pure function
   (`app/core/permissions.py::authorize`).
4. **The role-assignment rules** answer *(actor's role, role being granted) → allow/deny*, as a
   separate table (`may_assign`). This is the step that prevents privilege escalation, and it is
   separate from step 3 on purpose — see §3.

**Roles are workspace-scoped (decision D1).** A role is always a column on *one membership row*.
`admin` in workspace A confers nothing in workspace B, and the schema is what makes that true:
there is no `users.role` column, and there could not be, because a user who owns one workspace
and is a member of another has two roles.

**`User.is_platform_admin` is not part of this model (decision D2).** It guards `/api/v1/admin/*`
only, it appears in no input schema, and it is read nowhere in `app/core/permissions.py` or
`app/services/authorization_service.py` — asserted by
`test_the_matrix_has_no_platform_admin_escape_hatch`. A "platform admins may do anything"
short-circuit is threat **T5.5**, and the way not to have it is not to write it. Since Phase 3c-2
the claim is also enforced by the **database**: the application's credential holds column-level
`UPDATE` on `users` that does not include `is_platform_admin`, so no code path of the
application's - present or future - can set it. The surface it guards, and the four controls on
it, are **§10**.

---

## 2. The permission matrix

<!-- BEGIN GENERATED: permissions -->
### 2.1 Action → allowed roles

| Action | `owner` | `admin` | `member` |
|---|:---:|:---:|:---:|
| `workspace:read` | ✅ | ✅ | ✅ |
| `member:add` | ✅ | ✅ | ❌ |
| `note:create` | ✅ | ✅ | ✅ |
| `note:list` | ✅ | ✅ | ✅ |
| `member:role_change` | ✅ | ✅ | ❌ |
| `member:remove` | ✅ | ✅ | ❌ |
| `member:leave` | ✅ | ✅ | ✅ |
| `workspace:delete` | ✅ | ❌ | ❌ |

### 2.2 Role assignment: who may grant which role

Read as *"a caller holding the row's role may grant the column's role"*.

| Actor's role | may grant `owner` | may grant `admin` | may grant `member` |
|---|:---:|:---:|:---:|
| `owner` | ✅ | ✅ | ✅ |
| `admin` | ❌ | ❌ | ✅ |
| `member` | ❌ | ❌ | ❌ |

### 2.3 Member management: whose membership may be acted on

Read as *"a caller holding the row's role may change or remove a member who currently holds the column's role"*.

This table is about **somebody else's** membership. Leaving is `member:leave` in §2.1 and is not filtered through here, so the empty `admin` / `admin` cell does not trap an admin in a workspace they would rather leave.

| Actor's role | may act on `owner` | may act on `admin` | may act on `member` |
|---|:---:|:---:|:---:|
| `owner` | ✅ | ✅ | ✅ |
| `admin` | ❌ | ❌ | ✅ |
| `member` | ❌ | ❌ | ❌ |
<!-- END GENERATED: permissions -->

**Workspace creation is deliberately absent from §2.1.** The matrix maps *(role, action)*, and at
the moment a workspace is created the caller has no role in it — the workspace does not exist, so
no membership can. Creation is gated by authentication alone (and bounded by rate limiting, which
is not an authorization question). Inventing a role for a caller who has none is the kind of
fiction that later answers a real question wrongly.

**The matrix grows one phase at a time.** `note:create` and `note:list` arrived with Phase 3b;
member removal, role changes, ownership transfer and workspace deletion are 3c. Actions are
**not** pre-declared for endpoints that do not exist, because an action with no call site has a
policy nobody can verify against behaviour — and
`tests/integration/test_workspaces.py::test_every_action_has_an_http_probe` fails if one is added.
That control did its job when 3b landed: adding two actions produced sixteen failing tests naming
the missing expectations, probes and document rows, before any note endpoint was tested at all.

### 2.4 Notes: the object-level policy (Phase 3b)

§2.1 answers *"may a caller holding this role do this kind of thing in this workspace?"*. That
question is **not sufficient for a note**, and the gap between the two is exactly where OWASP
**API1 (Broken Object Level Authorization)** lives.

A role matrix can say "members may read notes". It cannot say "…except the private ones that are
not theirs", because the answer depends on the **object** — who wrote it and how it is marked. So
notes have a second policy, keyed on `(action, visibility)` and resolved against the caller's
*relationship* to that one row: author, or a role in its workspace.

Read as *"a caller with this relationship to a note of this visibility may perform this action"*.
The `author` column means **by virtue of authorship alone** (it is computed with the weakest
role), and every role column means **a non-author** holding that role.

<!-- BEGIN GENERATED: note-permissions -->
| Action | Visibility | `author` | workspace `owner` | workspace `admin` | workspace `member` |
|---|---|:---:|:---:|:---:|:---:|
| `note:read` | `private` | ✅ | ❌ | ❌ | ❌ |
| `note:read` | `workspace` | ✅ | ✅ | ✅ | ✅ |
| `note:edit` | `private` | ✅ | ❌ | ❌ | ❌ |
| `note:edit` | `workspace` | ✅ | ❌ | ❌ | ❌ |
| `note:delete` | `private` | ✅ | ❌ | ❌ | ❌ |
| `note:delete` | `workspace` | ✅ | ✅ | ✅ | ❌ |
<!-- END GENERATED: note-permissions -->

Three things in that table are decisions worth defending, and all three are argued in full in
`app/core/permissions.py`:

1. **A private note is readable by its author and by nobody else** — not by the workspace's owner,
   not by its admins. A privacy control with an administrative exception is not a privacy control;
   roles are grantable (§2.2: an owner may grant `owner`), so "owners may read private notes"
   makes *becoming an owner* the way to read them; and the explicit, audited alternative is to set
   `visibility=workspace`. **The cost:** an owner cannot moderate, review or even *discover*
   content they are nominally responsible for while it is private. An organisation with a legal
   duty to inspect everything in its workspaces cannot meet it with this design, and the answer
   for such a deployment is a declared, audited access path — not a back door in this table.
2. **Editing is author-only at both visibilities.** An admin who could edit a colleague's note
   could alter what that person is recorded as having written, under their name. That is
   attribution forgery, not moderation — and the moderation need is served by deletion, which
   removes content without rewriting authorship. A workspace-visible note therefore cannot be
   corrected by anybody but its author, even for a typo. Accepted.
3. **Deletion is the one place somebody acts on another user's object**, and only for
   workspace-visible notes. A note shared into a workspace is that workspace's business; a private
   note never was. Every moderator deletion is audited with the author's id, a `by_moderator`
   flag, and **the note's visibility at the moment of deletion** — which is what lets the trail
   show the rule was honoured after the row is gone.

**`note:create` is in §2.1 and not here**, which is the mirror image of workspace creation's
absence: at the moment a note is created there is no object to be in a relationship with, so the
only question available is the *(role, action)* one.

---

## 3. Why role assignment is a second table

This is the single most important design decision in Phase 3a, so it gets its own section.

An `admin` may add members (§2.1). If that were the only check, an admin could add **another
admin** — a peer they did not have to convince anybody about — or an **owner** they control, and
from there the workspace is theirs. One POST.

That is OWASP **API5** / threat **T5.2**, and the reason it is interesting is that **it arrives
through an endpoint the admin is legitimately allowed to call.** No check on the endpoint can
catch it. There is nothing wrong with the request, the caller, the route or the first permission
check. What is wrong is the *value of one field*, and the only thing that can refuse it is a
second question asked after the first has already said yes:

```
authorize(role, MEMBER_ADD)        →  may this caller add somebody?
may_assign(role, requested_role)   →  may this caller create one at that level?
```

The invariant behind §2.2 is that **the privilege ceiling of a workspace cannot be raised from
inside it**: nobody may grant a role above their own.
`test_nobody_may_grant_a_role_above_their_own` asserts that as a property over the whole table,
so a widened cell fails twice — once as "this is not what we decided" and once as "this breaks
the rule the decisions came from".

---

## 4. 404 or 403 — what each status reveals

| Situation | Status | What the caller learns |
|---|---|---|
| Workspace does not exist | **404** | nothing |
| Workspace exists, caller is not a member | **404** | nothing — byte-identical to the row above |
| Caller **is** a member, role lacks the action | **403** | that their role is insufficient — which they could already infer |
| Caller is a member, may add, may not grant *that role* | **403** | same; the two 403s are indistinguishable |
| Target `user_id` is not a member of this workspace | **404** | nothing — byte-identical to a user id that belongs to nobody |
| Caller may act, but the workspace's **state** forbids it (last owner) | **409** | that this workspace has one owner — and only a caller who may already demote them learns it |
| `confirm_name` does not match | **409** | nothing; the refusal echoes neither the real name nor the submitted one |
| Authenticated, authorised, password proof too old | **401** + RFC 9470 challenge | that a recent password is required — which a client must be told, or it refreshes forever |
| Authenticated, **not** a platform admin, on any `/api/v1/admin/*` route | **404** | nothing — byte-identical to a path that does not exist (§10) |

**A non-member must get 404.** If they got 403, the status code would be an *existence oracle*: an
attacker with any valid account could send workspace ids and sort the answers into "real
workspace I am not in" and "no such workspace". UUIDs make blind guessing impractical (122 bits),
which is why that is defence in depth and not the control — identifiers leak through shared
links, copied URLs in support tickets, referrer headers, screenshots and log aggregators. The
moment an attacker *has* an id, 403 confirms it and 404 does not, and **confirmation is what turns
a leaked identifier into a target**.

It is structural rather than careful. `get_membership_or_404` asks one question through an inner
join, so at the point of refusal the function *does not know* whether the workspace exists. There
is no branch that could leak it because there is no knowledge to leak — the difference between a
response that happens to be identical and one that cannot differ.

**A member must get 403.** They already know the workspace exists; 403 reveals nothing new and
tells a correct client the one thing it needs — *do not retry, this needs a different role*.
A 404 there would be a lie that breaks clients and sends users to support with the wrong
question.

In one line: **404 protects existence; 403 is correct once the caller is already known to know.**

**403 before 409, and 403 before 401.** Phase 3c-1 added two statuses that can co-occur with a
403, and both are ordered behind it deliberately:

- An admin aiming at the last owner gets **403, not 409**. A 409 would tell them the workspace has
  exactly one owner, which is a fact about its governance that an admin is not otherwise told and
  that anybody planning a takeover would want first. Authorization runs before the state check, so
  they are refused for what they are and learn nothing about the count.
- A caller whose role forbids the action gets **403, not the 401 freshness challenge**, even when
  their password proof is also stale. Asking somebody to re-enter their password and then refusing
  them anyway trains them to type it on request, which is the behaviour every credential-phishing
  attack needs. It costs nothing to order correctly: freshness bounds what a token *thief* may do,
  and a thief who fails authorization has already been stopped.

Tested by `test_a_user_from_another_tenant_gets_404_identical_to_a_nonexistent_workspace`, which
compares body **and** headers byte-for-byte with a shared `X-Request-ID` holding constant the one
field designed to differ.

### 4.1 The one place two 404s differ, and why it is safe

`POST /workspaces/{id}/members` answers 404 with one body for "no such workspace / not a member"
and a **different** body for "no registered user with that address". That looks like an oracle and
is not — but only because of **ordering**: the membership check runs first, unconditionally, so
reaching the second body requires already being an owner or admin of the workspace and therefore
already knowing it exists. A non-member gets the workspace 404 whatever address they send.

The ordering is the control, not the wording. If the email were resolved first, a non-member could
probe address existence against any workspace id at all.
`test_a_non_member_cannot_probe_email_existence` asserts the property the distinct bodies rest on.

---

## 5. Where each control lives

| Control | Module | Test |
|---|---|---|
| Bearer token → `User` | `app/api/deps.py` | `tests/integration/test_login.py` |
| *(user, workspace)* → role; 404 for a non-member | `app/services/authorization_service.py` | `test_workspaces.py` §1 |
| *(role, action)* → allow/deny | `app/core/permissions.py` | `tests/unit/test_permissions.py` |
| *(role, granted role)* → allow/deny | `app/core/permissions.py` | `tests/unit/test_permissions.py` |
| Tenant scoping in the `WHERE` clause | `app/services/workspace_service.py` | `test_workspaces.py` §1 |
| Input allow-lists (`extra="forbid"`) | `app/schemas/workspace.py` | `test_workspaces.py` §3 |
| Output allow-lists | `app/schemas/workspace.py` | `test_workspaces.py` §3 |
| Role vocabulary enforced by the database | `CHECK` in migration `0009` | `test_the_role_check_constraint_matches_the_role_enum` |
| One membership per user per workspace | `UNIQUE` in migration `0009` | `test_adding_an_existing_member_returns_409...` |
| *(actor role, target's role)* → may act on | `app/core/permissions.py` (`MANAGEABLE_ROLES`) | `tests/unit/test_permissions.py` |
| *(action, roles touched)* → needs a recent password | `app/core/permissions.py` (`requires_fresh_authentication`) | `tests/unit/test_permissions.py`, `test_membership_actions.py` §4 |
| Step-up gate itself (`auth_time` from the DB) | `app/api/deps.py` (`require_fresh_authentication`, 2c-4) | `test_auth_freshness.py`, `test_membership_actions.py` §4 |
| "At least one owner", under concurrency | `workspace_service._lock_owner_memberships` (`SELECT … FOR UPDATE`) | `test_last_owner_concurrency.py` |
| Deliberate confirmation on an irreversible flow | `app/schemas/workspace.py` (`WorkspaceDeleteConfirmation`) | `test_membership_actions.py` §6 |
| Least privilege on the membership tables | migrations `0008`, `0011` | `test_database_privileges.py` |

**Routes contain no authorization decisions and never query `workspaces` or
`workspace_memberships`** — asserted by `test_routes_do_not_query_workspace_tables_directly`,
which reads the route modules' source. API1 and API5 are bugs of *omission*, so they are
prevented by there being nothing in the route to omit, not by care.

The cost, stated: a reader of a route file cannot see what the rules *are*, only that there are
some. Read this document and the matrix, then read the test that says no route bypasses it.

3c-1 widened that cost in one specific way worth naming. The freshness gate is handed to the
service as a **callable** rather than declared as a route dependency, because the decision depends
on which roles the request touches and the route does not know them. So a reader of
`workspaces.py` cannot see that deleting a workspace requires a recent password either — the
requirement is in `app/core/permissions.py`, the wiring is in `app/api/deps.py`, and the
enforcement is in the service. The alternative (`Depends(require_fresh_authentication)` on the
route) would be visible in the signature and would run *before* authorization, which is the
ordering §4 explains must not happen.

### 5.1 The confirmation on workspace deletion, and what it is not

`DELETE /workspaces/{id}` requires a body: `{"confirm_name": "<the workspace's exact name>"}`.

**What it is for (OWASP API6, sensitive business flows).** A `DELETE` with an empty body is one
request away from being sent by a mis-wired client, a double-clicked button, a retried script or a
request forged from another origin, and the result is unrecoverable — the cascade takes every
membership and every note with it. Requiring the caller to reproduce the name of the thing makes
the request impossible to send *by accident* while leaving it entirely possible to send on purpose.

**What it is not: a second credential.** Every member of the workspace knows the name. It is not
authentication, not authorization and not a secret, and it is listed here rather than in the
authorization table for that reason. The controls that stop an *attacker* are `owner`-only
authorization and the freshness gate; this one stops a mistake. Treating it as a factor is the
misreading this paragraph exists to prevent — which is why a non-owner sending the **correct** name
still gets 403, and a stranger sending the correct name still gets 404, both asserted as tests.

Two details: whitespace around the value is trimmed (a name copied out of a UI brings a trailing
space often enough that refusing it would teach users the control is broken rather than careful),
and case is **not** folded (that is where "delete the workspace called Production" starts matching
"production"). A mismatch is **409**, not 422: the body was well-formed and was processed, and what
failed was a comparison against the resource's current state. A missing, blank or wrong-typed field
is a shape error and really is 422.

---

## 6. Defence in depth on the membership tables

The application's database role (`apiguard_app`, decision D7) is granted from what the code
actually does, table by table, and each grant is added by the migration that needs it (D10). The
two tables of this area now stand at:

| Table | `apiguard_app` holds | Added by | Because |
|---|---|---|---|
| `workspaces` | `SELECT`, `INSERT`, `DELETE` | 0008, 0011 | create, read, and `DELETE /workspaces/{id}`. **No `UPDATE`** — there is no rename endpoint |
| `workspace_memberships` | `SELECT`, `INSERT`, `UPDATE`, `DELETE` | 0008, 0011 | add, read, change a role, remove a member — and `SELECT … FOR UPDATE`, which needs `UPDATE` |

Phase 3a could say that *a fully compromised application process cannot promote anybody, evict
anybody or delete a tenant, because the credential it holds is not permitted to*. **That sentence
is no longer true, and this is where it stopped being true.** 3c-1 gave the runtime role `UPDATE`
and `DELETE` on memberships and `DELETE` on workspaces, because the endpoints it added cannot work
without them. The honest replacement:

- A compromised process **can** now rewrite any membership and delete any workspace. What it
  cannot do is anything the schema still withholds: it cannot `UPDATE` or `DELETE` an audit row
  (the append-only trigger, enforced rather than advisory because the grant is `INSERT` + `SELECT`
  only), it cannot alter a schema, and it cannot delete a user.
- `workspaces` deliberately has **no `UPDATE`**, and that absence is load-bearing twice over: the
  obvious reason is that no endpoint renames a workspace, and the second is that `workspaces.name`
  is the value `confirm_name` compares against (§5). A role that could rewrite the name could
  defeat the deletion confirmation by renaming the target to whatever it had already typed. It is
  also why the last-owner lock is taken on the **membership** rows and not on the workspace row:
  locking the workspace would have required exactly this grant, for a lock and nothing else.
- One privilege fact is worth knowing because it is counter-intuitive and was established by
  experiment rather than assumed (migration 0011): **`ON DELETE CASCADE` needs no privilege on the
  child table.** PostgreSQL runs referential actions as internal triggers that do not re-check the
  caller's rights, so `DELETE ON workspaces` is in effect the right to destroy every membership
  and every note that depends on a workspace — even though the role holds no `DELETE` on `notes`
  at all. A reader auditing this role's grants would otherwise conclude that notes are safe from
  it.
- The second experimental finding: **`SELECT … FOR UPDATE` requires the `UPDATE` privilege
  specifically.** `SELECT` + `DELETE` is refused. So a lock is not a read, as far as the grant map
  is concerned — and in this case it cost nothing, because the role change needs `UPDATE` anyway.

---

## 7. What is NOT enforced yet

Written down because a security document that lists only what works is a marketing document.

Closed by Phase 3c-1, and kept here as pointers rather than deleted, because "where did that go?"
is a question somebody will ask of this section:

- **Owner invariants** are **enforced** — but not the invariant 3a wrote down here. 3a said
  "exactly one owner per workspace"; the right invariant is **at least one**, because a workspace
  with two owners is the legitimate intermediate state of every ownership transfer. Enforced as a
  locked state check that returns 409 (§4), not as a permission, and demonstrated under real
  concurrency in `test_last_owner_concurrency.py`.
- **Demotion, removal and workspace deletion** are **enforced**, with grants (§6), the role ×
  target × requested-role matrix (§2), the confirmation on deletion (§5) and step-up freshness on
  the owner-touching half of them.
- **Freshness (`auth_time`) on destructive actions** is **wired in**, reusing 2c-4's
  `require_fresh_authentication` rather than a second mechanism — which is why the gate is passed
  into the service as a callable instead of declared on the route: the decision depends on the
  roles involved, which the route does not know.
- **Note-level authorization** is **done** (Phase 3b, §2.4). What it did *not* close is below.

Closed by Phase 3c-2:

- **The platform-admin surface** is **built and guarded** — `GET /api/v1/admin/audit-events`
  behind `require_platform_admin`, the flag unwritable by the application's own credential, and
  the promotion script that is the only thing which sets it. **§10.**

Still not enforced:

- **No transfer-of-ownership endpoint.** Ownership moves in two requests — promote a successor,
  then step down or leave — and the window between them is a workspace with two owners, which is
  a state anybody looking at the data must expect to see. A single endpoint would be atomic and
  would be a second place where `owner` is granted; deliberately not built.
- **A removed member's notes are kept, and their private notes are then unreachable by
  anybody.** Accepted risk **R10** in `docs/THREAT_MODEL.md`. The alternative — deleting them —
  would make eviction a content-destruction tool available in one request to anybody who can
  evict, so this is the lesser cost, but it is a real one: the rows exist, are backed up, and are
  readable by no API caller until the member is re-added.
- **A workspace deletion writes one audit event, not one per evicted member.** So a member who
  asks "why did I lose access?" finds a `workspace_deleted` event and a count, not a row about
  themselves. The alternative lets one request write unboundedly many rows into an append-only
  table.
- **Nothing rate-limits destructive actions specifically.** An owner may demote, evict and delete
  as fast as the general limiter allows. An availability and blast-radius concern, not an
  authorization one.
- **No undo, and no soft delete.** A deleted workspace is gone, with its notes. The audit trail
  survives and says what was destroyed and how much of it, which is a record rather than a
  recovery. `confirm_name` (§5) is the whole of the protection against doing it by accident.
- **Note-level authorization has no per-note sharing.** A note is private or workspace-wide;
  there is no "share with these three people". That is a third access model beside membership and
  visibility, and three models that can each grant access is how a system becomes unable to
  answer "who can see this?". If it is ever wanted it should **replace** `visibility`, not join
  it.
- **No permission flags on a note response** (`can_edit`, `can_delete`). A client must infer its
  rights from §2.4 or discover them from a 403. Deliberate: a per-row rendering of the policy
  would be a second implementation of it, free to disagree with `NOTE_PERMISSIONS` the day
  somebody computes it with one conjunct missing. A later phase could add it **generated from the
  same table**.
- **Note revisions are not kept.** An edit overwrites, and only `notes.updated_at` records that
  it happened. Ordinary edits are deliberately not audited (volume; see §8), so there is no trail
  of *what* a note used to say — only of visibility changes and deletions. A note that was
  defamatory and then edited cannot be reconstructed from this system.
- **A workspace-visible note cannot be corrected by anybody but its author**, even by the owner,
  even for a typo (§2.4). The moderation path is deletion. Accepted, and the reasoning is that an
  editable-by-admin note makes attribution unreliable.
- **A per-user cap on workspace creation.** Any authenticated caller may create workspaces without
  limit beyond rate limiting. An availability concern (API4) rather than an authorization one.
- **Nothing constrains *why* a platform administrator reads the audit trail.** No reason field,
  no second-administrator approval, no notification to the tenants whose events were read, and
  nobody obliged to look at the `admin_audit_read` rows afterwards. Accepted risk **R11**. Every
  one of those is a *process* control that needs more than one person to mean anything, and this
  project has one. The technical half changes with Phase 7's row-level security, not before.
- **The promotion events name no operator.** `platform_admin_granted` carries
  `actor_user_id = NULL`, because an operator at a terminal is not an authenticated caller. The
  row says what happened and to whom, never who did it; what identifies the operator is who holds
  the owner credential and the shell history of the machine. Part of **R11**.
- **A workspace owner cannot see their own tenant's audit trail.** The only audit endpoint is the
  cross-tenant admin one; a tenant's own view of "who added and removed whom in my workspace" does
  not exist. It is a scoped query away and was deliberately left out of 3c-2, because an endpoint
  that returns audit rows to a *workspace* role needs its own decision about which event types and
  which metadata fields a member may see — and that decision is not "the same page with a
  predicate added".
- **Concurrent *additions* are reasoned, not demonstrated.** Two simultaneous adds of the same
  user race on `uq_workspace_memberships_user_workspace`; the argument that a unique index is the
  only atomic arbiter is demonstrated for `users` in `test_register_concurrency.py` and inherited
  here. Concurrent *demotions and removals* are no longer in this category — they are
  demonstrated, 20 runs, in `test_last_owner_concurrency.py`.

---

## 8. Audit events, and why `audit_events.workspace_id` has no foreign key

Phase 3a adds `workspace_created` and `member_added`, both carrying `workspace_id`. They are the
first events in this project that are about a **tenant** rather than an account.

`audit_events.workspace_id` is a plain UUID with **no foreign key, permanently** — reversing a
note in migration 0004 that promised Phase 3 would add one. Phase 3a looked and found that every
referential action either destroys evidence or breaks workspace deletion outright, because the
append-only trigger (migration 0005) and a foreign key want opposite things from the same rows:

| Action | What happens |
|---|---|
| `CASCADE` | deletes the record of what happened in a deleted workspace — and the trigger refuses `DELETE` on `audit_events`, so `DELETE FROM workspaces` would fail **forever** |
| `RESTRICT` | a workspace becomes undeletable the instant `workspace_created` is written, i.e. always |
| `SET NULL` | issues `UPDATE audit_events SET workspace_id = NULL`; the trigger permits one shape of `UPDATE` (anonymising `actor_user_id`) and refuses this, so workspace deletion fails |

The conflict is general rather than a quirk of this trigger: **an audit row must outlive the thing
it is about, and a foreign key exists precisely to stop a reference outliving its referent.** A
reference that must survive its target is not a foreign key — it is a recorded value that happens
to be an id.

Widening the trigger to allow `workspace_id → NULL` was considered and rejected: that specific
mutation is the one an attacker would want, because detaching events from their workspace hides
*which tenant* an action happened in while leaving the table looking complete.

**The cost**, since there is one: nothing in the database stops a garbage value. What bounds it is
that `record_event` is the only writer and is always called with a workspace id resolved or created
in the same transaction, and `test_every_audit_workspace_id_refers_to_a_real_workspace` asserts
every row resolves. That test is necessarily vacuous for a workspace that has since been deleted —
which is exactly the case the design exists to preserve.

### 8.1 What the events deliberately do not record

- `workspace_created` stores **no metadata at all** — not the name. The name is user-supplied text
  that can change, and a frozen copy in an append-only table with no deletion path (accepted risk
  **R6**) would be a second place a workspace's name lives.
- `member_added` stores `member_user_id` and `role`, and **not the email address**. The address is
  the *input* to the endpoint, so it is the value sitting in scope at the call site — exactly what
  gets added to a metadata dict by somebody being helpful. `extra="forbid"` on every metadata
  schema refuses it.
- `role` is recorded because it is what makes the escalation question answerable afterwards: a
  trail of `member_added` events with `role=admin` is what an investigation reads to find out when
  a workspace acquired administrators.
- **A refused add writes no audit row.** The attempt goes to the log at `WARNING`
  (`role_assignment_denied`), where volume is survivable because logs rotate. An attacker-driven
  write amplifier on an append-only table with no retention policy is a denial-of-service wearing
  a compliance badge. **Logs are for us; audit rows are for the account holder.**

Workspace events are **not** on `GET /users/me/security-events`. That page is about authentication
to *your account*; membership changes belong on a workspace audit log, which is a later phase.

### 8.2 The note events (Phase 3b), and the two that are deliberately absent

Four note operations exist and **two** write audit rows. The split is volume against security
value — the same test `token_refreshed` failed in 2c-3, applied to a resource whose entire purpose
is that users write to it constantly.

| Operation | Audited? | Why |
|---|---|---|
| `DELETE /notes/{id}` | **yes** — `note_deleted` | destructive, irreversible, and the only operation in the API where a user acts on **somebody else's object** |
| `PATCH` changing `visibility` | **yes** — `note_visibility_changed` | changes **who can see the content**; rare, and a disclosure event |
| `PATCH` changing title/content | no | the highest-volume operation there is; an author-only edit changes who can see nothing, and `notes.updated_at` records that it happened |
| `POST /notes` | no | the note row **is** the record — `created_at`, `owner_user_id` and `workspace_id` are all on it, more durably than a copy would be |

`note_deleted` carries three fields and each is load-bearing:

- **`author_user_id`** — somebody other than the actor when a moderator deletes. "Whose note did
  this admin delete?" is the first question an investigation asks, and `actor_user_id` answers the
  opposite one.
- **`by_moderator`** — derived (`not is_author`) and stored anyway, because a stored flag is
  queryable in one predicate while an inference has to be re-derived, and re-derived wrongly.
- **`visibility` at the moment of deletion** — the field that makes the decision *checkable*. The
  policy permits a moderator delete only for a workspace-visible note (§2.4) and the note is gone
  afterwards, so without this a `by_moderator=True` row would be indistinguishable from the one
  case the policy forbids.

**The title and content are not recorded, in either event.** They are the user's own text, a
deletion is very likely a request to be rid of them, and this table has no deletion path at all
(**R6**) — so copying content into it would turn "delete my note" into "move my note somewhere it
can never be deleted".

**A refused note operation writes no audit row**, for the reason §8.1 gives about refused adds:
any member of a workspace could otherwise grow an append-only table at will.

**The honest limitation of the audit-coverage inventory.** `PATCH /notes/{id}` is one route with
two audit behaviours, so `test_every_state_changing_route_is_audited_or_explicitly_exempt` asserts
that the route **has** an audited path, not that every call to it writes one. The other half is a
separate, deliberate test (`test_a_title_only_edit_writes_no_audit_event`) rather than an omission.

---

## 9. Accepted risk R9 — the member-add endpoint reveals whether an email is registered

`POST /workspaces/{id}/members` takes an email address and answers 404 if nobody is registered with
it. So an owner or admin can use it to check whether an address has an account here. Full entry in
[THREAT_MODEL.md](THREAT_MODEL.md) §8; the short version:

- **Why not closed:** answering 201 regardless tells the caller they added somebody who will never
  arrive, which makes the feature unusable; the right fix is an invitation by email, and there is
  no email channel in this project.
- **What bounds it:** the caller must already be an owner or admin *of that workspace* (a stranger
  cannot probe at all — §4.1), and the endpoint is rate limited **per authenticated caller** at 20
  per hour. Per caller, not per IP, because an attacker changes IP for free and cannot change which
  account a token belongs to without logging in again. That number is literally *how many
  address-existence checks one account may make per hour*.

---

## 10. The platform-admin surface (Phase 3c-2)

`/api/v1/admin/*` is the only part of this API that is **not** tenant-scoped. One endpoint lives
there today — `GET /api/v1/admin/audit-events`, which returns the audit trail of every workspace
in the deployment with no workspace predicate in the query. Everything below exists because that
sentence is true.

### 10.1 The privilege is a key to one door, not a rank

`is_platform_admin` is a boolean column on `users`. It is **not** a role: it does not appear in
§2's tables, `authorize()` has no branch for it, and there is no ordering in which it sits above
`owner`. A platform administrator who is not a member of a workspace gets the same **404** from
that workspace as any other stranger — asserted over HTTP with a real administrator who is
simultaneously reading both tenants' audit rows, which is the only way to state the two facts
together.

The way not to have the escalation is not to write it (T5.5). A short-circuit would be three
lines, would make every test in §2 pass, and would be discovered by somebody reading the code
during an incident.

### 10.2 Four controls, and what each one is for

| Control | What it stops | What it does not stop |
|---|---|---|
| The flag is settable only by the **schema owner's** credential | Any request, any ORM path, any SQL injection through the application's connection, from granting it (T3.4) | An operator who holds `MIGRATION_DATABASE_URL`, and the bootstrap superuser |
| Read **from the database per request** | A revoked administrator continuing until their token expires | Anything, during the request already in flight |
| **Fresh authentication** (RFC 9470, 2c-4's gate) | A thief with a stolen access token alone reading the trail | A thief who also has the password, within the window |
| **Per-administrator rate limit** | Mass export of the whole trail, and write amplification on the append-only table | A patient reader; the limit bounds rate, not totals |

None of the four is a second pair of eyes. That gap is accepted risk **R11** and is named in §7.

### 10.3 Why a non-administrator gets 404 and not 403

§4's rule is often misread as "403 for authorisation failures". It is not: a workspace *member*
gets 403 because they already know the workspace exists, and a *non-member* gets 404. A
non-administrator has no relationship with the admin surface at all, so it is the second case.

The response is **byte-identical** to the one for a path that does not exist — same status, same
body, same headers — compared against a real unrouted path under the same prefix with
`X-Request-ID` pinned, because that header is the one field designed to differ. The guard also
runs **before** query-parameter validation, so a malformed `event_type` is a 404 too: a 422 there
would prove the route exists and the whole effect would be gone.

What this buys, stated honestly: against anybody reading this public repository it conceals
nothing. What it does is deny a *prober* a signal — a scan cannot distinguish the admin surface
from a typo, and `/docs`, `/redoc` and `/openapi.json` are all off in production, so the route
list is not available either. It is a small, cheap property, not a security boundary; the boundary
is the guard.

### 10.4 The gates are ordered: admin first, freshness second

A caller who is both unauthorised **and** stale gets the 404, with no `WWW-Authenticate` header.
Same rule as 3c-1's "403 before the 401 challenge" and for the same reason: asking somebody to
re-enter their password and then refusing them anyway trains them to type it on request, which is
the behaviour every credential-phishing attack needs.

This is why the freshness check is a **call in the handler body** (3c-1's `FreshnessGate`) rather
than a second declared dependency. Two declared dependencies would run in FastAPI's resolution
order, which is a property of the framework and not a decision anybody wrote down. The cost of the
ordering is a disclosure, and it is accepted rather than unnoticed: a stale caller gets 401 if they
are an administrator and 404 if they are not, so a thief holding a live token can learn whether the
account they stole is a platform administrator.

### 10.5 One read is audited, and ordinary reads are not

Every successful `GET /admin/audit-events` writes an `admin_audit_read` event. No other read in
this API writes anything, and the difference is not inconsistency:

- **Ordinary reads are the traffic.** Auditing them would make an append-only table (R6, no
  retention policy) grow with request volume, and it would bury the handful of events somebody
  actually looks for in an incident. A caller reading their own data is also not an event: it is
  the product working.
- **This read is a cross-tenant disclosure** of other people's data to somebody who has no
  relationship with it. That is the definition of the thing an audit trail exists to record. A
  privileged-access control that nobody can review afterwards is half a control — hence *who
  watches the watchers*.

What the row records is the **query**, not the result: the administrator, the filters, and how many
rows were disclosed. So the read is reproducible by a reviewer, without copying a slice of the
audit log into the audit log — which would double the growth of the one table nobody can clean up,
in the name of recording it.

A **refused** read writes nothing. A row per refusal would hand any authenticated caller a write
amplifier on an append-only table with one loop, which is the same shape `rate_limited` is exempt
from auditing for (§8.1). Refusals go to the application log, which can be rotated.

### 10.6 Promotion is an operator act

`python -m app.scripts.platform_admin grant|revoke --email <address>` connects with
`MIGRATION_DATABASE_URL` — the schema owner, not the application. That is not a convenience: the
application's credential **cannot** write the column, so the privilege boundary and the
operational boundary are the same line instead of two lines free to drift. The command is what the
narrow grant forces an operator to use, and a test asserts it **fails** when handed the
application's credential.

Confirmation is **retyping the address**, not `[y/N]`. A yes/no prompt guards against a slip of
the finger; the dangerous mistake here is being certain about the wrong account — a copied address
with a trailing character, the wrong one of two colleagues — and only a confirmation that makes the
operator look at the account again catches that. Same reasoning as `confirm_name` (§5.1), with one
deliberate difference: the retyped address is case-folded, because an address has a canonical form
the database itself enforces, while a workspace name is free text whose exact form is the thing
being confirmed. A prompt stricter than the database would refuse a correct answer, which is how a
confirmation control teaches people to pass `--yes`.

The audit row's actor is **NULL**, deliberately: there is no authenticated caller, and inventing
one would be a false attribution in a table that can never be corrected. What that costs is in
§7 and in R11.

---

## 11. HTTP hardening and the operator deactivation script (Phase 4b)

Four controls, and the thing they have in common is that **three of them are properties of every
response rather than of any route.** That is why they live in middleware and why the test that
matters is an inventory over response *types* rather than over endpoints.

### 11.1 The security headers

Five go out on every response, one is removed, and the argument for each is in
`app/core/headers.py` rather than repeated here. The two worth restating in an architecture
document because they shape how the API may be deployed:

- **`Cache-Control: no-store` is on every response, not only the authenticated ones.** The
  predicate it replaces - "does the request carry an `Authorization` header?" - is already wrong
  twice: `POST /auth/login` carries no such header and returns two tokens in its body, and
  `POST /auth/register` carries none and returns an email address. There is no response in this
  API anybody wants cached (`/api/v1/health` is the only candidate, and a cached liveness answer
  is a stale "ok" from a process that may have died), so the exemption list would be empty - and
  *an exemption mechanism with no user is attack surface* (**D16**). **The consequence for a
  deployment: this API cannot be placed behind a cache for performance without changing that
  line.**
- **`Content-Security-Policy` is relaxed for `/docs` and `/redoc`, and the relaxation does not
  exist in production.** The documentation pages load executable code from a third-party CDN and
  boot from an inline `<script>`, so under `default-src 'none'` they render blank. The wider
  policy is built only when `ENVIRONMENT != production`, where those paths are already 404
  (T8.1) - so it is **absent** in production, not merely unreachable. Absent and unreachable fail
  differently: an unreachable branch becomes reachable the day somebody changes a path
  comparison.

**The one response that does not pass through the middleware is the 500**, and it was found by
probing rather than by reading. Starlette builds its stack as
`ServerErrorMiddleware -> user middleware -> ExceptionMiddleware -> router`, and a handler
registered for `Exception` is installed on the *outermost* of those - so a route that raises
propagates past every middleware this application adds. One `SecurityHeaderPolicy` object
therefore serves two call sites: the middleware, and the 500 handler reading it off `app.state`.

### 11.2 What CORS is actually relaxing

The same-origin policy stops a page on another origin from **reading** a response from this API.
It does not stop the page from **sending** the request: a cross-origin `POST` is dispatched and
arrives here whatever the configuration says. So the allow-list governs who may read answers, and
what stops a hostile page from *acting* is that it holds no credential to attach.

That last clause is what `allow_credentials=False` preserves. With credentials allowed, a browser
attaches cookies and HTTP authentication to a cross-origin request and lets the page read the
response - which makes every state-changing endpoint reachable from any allow-listed origin with
the user's ambient credential. This API has no cookie, so the setting would buy nothing and cost
that; it is passed as a literal `False` so the day somebody needs cookies, the diff says so.

**Measured and recorded:** a refused preflight does not receive an empty `Access-Control-*`
family. Starlette omits `Access-Control-Allow-Origin` - which is what makes the browser refuse -
and still sends `Allow-Methods` and `Allow-Headers`, so a cross-origin page learns which methods
and request headers this API accepts. That is disclosure, not access: no response body becomes
readable, and the same two facts are obtainable by sending the requests directly. Pinned by a test
so a future Starlette that changes it is a visible change.

### 11.3 The Host allow-list, and what the attack class is here

The famous Host-header attack is **password-reset poisoning**, and it does not apply: this API
builds no absolute URLs. No email, no reset flow, no `Location` header anywhere in the codebase,
no link in any response body. The 4b definition of done asked for the threat to be named before
the middleware was added, because a control for a threat you cannot state is cargo cult.

What is left and is real:

| | |
|---|---|
| **Cache poisoning** | A shared cache keys an entry on the path and on whatever `Vary` names, not on `Host` unless configured to - so a response served for a foreign `Host` can be returned to other clients. §11.1's `no-store` is the other half, and the two are independent: one asks caches not to store, this one means there is no such response to store |
| **Routing confusion** | `Host` is how a proxy, ingress or load balancer picks a backend. A request arriving here with a `Host` this deployment does not serve was routed by accident, by a default-backend rule, or by somebody probing the origin past the proxy - and answering it normally makes this process the default backend for any name that resolves to it |
| **Reflection** | `Host` is the one request field that names **us** rather than the caller, and it is easy to forget where it ends up: a log line, a metric label, a `WWW-Authenticate` realm, any future webhook URL |

So the honest statement is that this control closes no hole the API has today; it makes sure a
future feature cannot open one, for one header comparison per request.

`ALLOWED_HOSTS` defaults to `["*"]`, which switches the check **off**, and the strength of the
setting is therefore entirely in the production refusal: `"*"` and an empty list are both refused
at start-up, because they are the same mistake - deploying without setting the variable - failing
in opposite directions. The default cannot be a real host list, because the right list is a fact
about a deployment's DNS and any fixed choice breaks somebody (`127.0.0.1` breaks `localhost`,
`localhost` breaks a container reached by service name, either breaks the test suite). A default
that breaks local development is a control a developer deletes rather than configures.

Wildcard patterns (`*.example.com`) are refused in **every** environment, which is narrower than
Starlette's own middleware: a wildcard makes a subdomain nobody remembers creating - including a
dangling DNS record pointing at a provider somebody else can claim - a valid `Host` for this API.

### 11.4 Deactivation is an operator act (decision D13)

`python -m app.scripts.user_status deactivate|reactivate --email <address>` is the only thing that
writes `users.is_active`. Migration **0013** revoked the application's column-level
`UPDATE (is_active)` on `users`, so the privilege boundary and the operational boundary are the
same line - exactly the shape §10.6 gives `is_platform_admin`. **The two columns that decide
whether an account may act at all are now both outside the application's reach**, and the writes
the runtime role may still make to `users` are `INSERT (id, email, password_hash)` and
`UPDATE (password_hash, updated_at)`, with no exception beside them.

What the revoke buys, in both directions, and the second is the one that is easy to miss:

- a compromised application process cannot **deactivate** every account in the database with one
  `WHERE`-less statement - a denial of service needing no volume at all, and one the application
  writes no audit event for because it was never supposed to make the write;
- it cannot **reactivate** an account an operator switched off. Deactivation is the containment
  step for a compromised or abusive account, so a credential that can undo containment means the
  containment is only as strong as the web process - which is the thing that was compromised.

**Deactivation also revokes every live refresh-token family, and that is not redundant.**
`is_active = false` already refuses every request, because the flag is read from the database on
every one. The revocation is what makes **reactivation** safe: if the families survived, switching
the account back on - which is what an operator does after a password reset - would silently
restore every session that existed at the moment of deactivation, *including the attacker's*. The
containment would be undone by the recovery step and nothing would say so. Access tokens are
covered by the same act, because each carries its family's `fid` (2c-3).

Reactivation deliberately revokes nothing and records `revoked_session_count: 0`. The zero is a
claim rather than a formality: it is the trail stating that nothing was revived.

The flag, the revocation and the audit event are **one transaction**, and the three fail in
different directions - the flag without the revocation is the bug above, the revocation without
the flag logs everybody out of an account that can log straight back in, and either without the
event is a security-relevant act with no record of it.

Confirmation is **retyping the address**, as in §10.6, and it matters more here: this action is
visible to its subject immediately. The wrong person is logged out of every device mid-sentence
and cannot log back in, whereas a promotion applied to the wrong account is quietly wrong until
somebody notices.

The audit row's actor is **NULL** for the same reason §10.6 gives, with the same cost: the row
says what happened and to whom, never who did it. What identifies the operator is who holds
`MIGRATION_DATABASE_URL` and the shell history of the machine it ran on.
