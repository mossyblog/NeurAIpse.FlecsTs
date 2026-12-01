# Moving a legacy tenant to managed security

`npm run security:migrate-managed` moves an existing tenant from **legacy permission arrays** (`memberships.permissions`,
for example `{invoice.save, invoice.read}`) to **managed security** (roles and assignments in the security module, and the
membership `{security.managed}`). It is a command for the operator, with the admin credential, like the seed
(`docs/security-seed.md`). Design of record: `docs/specs/security-module.md` §5.9 and U10, decisions D-60 to D-64.

It does **not** make a Superuser (run `npm run security:seed` first), does not create users that are not already members,
and never changes `security.enabled`.

The tool uses the security feature from `buildApplicationEngine`. It prepares containers with
`security.maintenance.tryRepair`, registers and configures roles with `security.roles.tryRegister`
and `security.roles.trySave`, provisions Subjects with `security.subjects.trySave`, and saves
assignments through `security.assignments.trySave`.

## What it does, in one picture

```text
             legacy actor                           managed actor
  memberships  {invoice.save, invoice.read}   ->   {security.managed}          (admin compare-and-set, last)
  security     (nothing)                        ->   Subject "Migrated <actor>"   (engine, as a Superuser)
                                                     + Receives -> role "Legacy permissions e1f6e1de (2)"
                                                       Grants -> invoice.save, invoice.read
```

- **One role per distinct permission set.** `{invoice.read, invoice.save}`, `{invoice.save, invoice.read}` and `{invoice.save, invoice.read, invoice.read}` are one set and share
  one role; the role is named by a digest of the set. An empty array gets a Subject and no role.
- **A Subject for every legacy member**, labelled `Migrated <actor id>`. A member who already has a Subject (created by the
  application while it was still on its array) keeps it and is given the role.
- **The marker is written last, per actor, and only when the engine agrees.** Before an actor's membership is flipped, the
  tool asks the engine what that actor may do and flips only when the answer is **exactly** the old array: nothing more
  (a role or hold the Subject already had, a cohort, a Superuser role) and nothing less (a suspended Subject). An actor
  that fails this check is left on its array and reported; the others continue.
- **The security containers are repaired first** (D-67). A tenant seeded before the four path segments above the security
  entities (`Security`, `Security::Subject`, `Security::Role`, `Security::Permission`) carried a `Container` tag leaves them
  unprotected: a command of another module could archive one, which locks the tenant out. The first write of an apply, before
  any role or Subject, is the Superuser's command `security.containers.repair`: it tags what is untagged, makes the missing
  `Security::Permission` and restores an archived `Security::Permission`, and writes nothing for a container that is right. It
  runs even when no legacy actor is left, so a tenant an earlier version of the tool already moved is protected by running the tool
  again. The dry run prints which containers it would repair (`containers: would repair 2 of 4 (...)`, or `containers: protected, nothing to repair`) and the report records it under `containers` (`planned`, then `repaired`, or `failed` with the reason; a
  failed repair stops the apply before any role is made). It never brings a Superuser back: it needs a live Superuser, and a
  tenant whose `Security`, `Security::Subject` or `Security::Role` is archived has none (use the seed's `--recover`).
- **Everything the tool changed is recoverable**: the report holds each previous array, and `--rollback` puts it back.

Supply each flag at most once. Repeated flags are usage errors (exit 2).

## Before you start

| Needed                               | Where                                                                                                             |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------- |
| a tenant with a Superuser            | `npm run security:seed` (`docs/security-seed.md`). The tool acts **as** one of them, through the engine.          |
| `security.enabled` on for the tenant | `jarvis.features`. The tool refuses a disabled or missing row and never flips it.                                 |
| `JARVIS_ADMIN_URL`                   | Environment. The admin role. Required; never the runtime role.                                                    |
| `JARVIS_RUNTIME_URL`                 | Environment. The `jarvis_runtime` role the API uses. Not needed by `--rollback`.                                  |
| `--tenant <uuid>`                    | The tenant. One tenant per run.                                                                                   |
| `--actor <uuid>`                     | Optional: the Superuser to act as. Default: the first Superuser (by id) whose membership is `{security.managed}`. |
| `--report <file>`                    | Required with `--apply`, optional for a dry run. A **new** file: an existing one is never overwritten.            |

Every Subject, role and assignment the tool writes is an ordinary engine command by that Superuser: it appears in
`entity_history` under that actor, with the commands `security.role.register`, `security.role.save`, `security.subject.save` and
`security.assignment.save`.

## The steps

**1. Dry run** (the default; writes nothing to the database):

```sh
export JARVIS_ADMIN_URL='postgres://<admin role>:<password>@<host>:5432/<database>'
export JARVIS_RUNTIME_URL='postgres://jarvis_runtime:<password>@<host>:5432/<database>'
npm run security:migrate-managed -- --tenant 3f1c0a52-8d7e-4b0e-9a55-1b3f5d9c7e21 --report plan.json
```

```text
role: Legacy permissions e1f6e1de (2) grants {invoice.save, invoice.read} to 2 actor(s)
role: Legacy permissions da6d8f81 (1) grants {invoice.read} to 1 actor(s)
actor: 0b6c...  {invoice.save, invoice.read} -> role Legacy permissions e1f6e1de (2), new Subject, planned
actor: 5d1e...  {invoice.read, invoice.save} -> role Legacy permissions e1f6e1de (2), new Subject, planned
actor: 9a40...  {invoice.read} -> role Legacy permissions da6d8f81 (1), existing Subject, planned
already managed: 1 actor(s)
warning: cohort c3d2...: include rule Sales comes before exclude rule Contractors: first-match-by-position and exclusion-wins decide a subject matching both differently; map it by hand
security:migrate-managed planned (dry run: nothing was changed in the database) (tenant 3f1c0a52-...)
```

Read the `blocked:` lines (the dry run exits 1 when there are any) and the `warning:` lines. Keep `plan.json` if you like;
it is a `dry-run` report and `--rollback` refuses it.

**2. Apply**, with a new report file:

```sh
npm run security:migrate-managed -- --tenant 3f1c0a52-8d7e-4b0e-9a55-1b3f5d9c7e21 --apply --report migrate-2026-11-22.json
```

The report is created exclusively with mode `0600` and flushed **before the first database write**. Updates are written to a private temporary file beside the report, flushed and renamed over it. Keep it: it is the
only copy of the previous arrays. Exit 0 means every legacy actor is flipped (`security:migrate-managed complete`); exit 1 means
some actor was left on its array (`incomplete`, with the reason beside it) or the run was refused.

**3. Check** (as the admin role):

```sql
SELECT actor_id, permissions FROM jarvis.memberships WHERE tenant_id = '<tenant>' ORDER BY actor_id;
```

and, as a Superuser, `GET /api/security/subjects/<actor>` (explain) for any actor: its permissions are the old array.

**4. If it has to be undone**, with the report of the apply:

```sh
npm run security:migrate-managed -- --rollback migrate-2026-11-22.json
```

## What blocks an apply

One blocker anywhere stops the whole apply **before any write** (no report file, no role, no Subject): a half-migrated tenant
is never the result of a refusal. The dry run prints the same blockers.

| `blocked:` says                                                           | Why                                                                       | What to do                                                                                     |
| ------------------------------------------------------------------------- | ------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `the tenant has no Superuser`                                             | Nobody can act, and the tool never makes one.                             | `npm run security:seed`.                                                                       |
| `no Superuser of the tenant has a security.managed membership`            | The tenant's Superusers cannot authenticate as managed members.           | Check the seed ran to the end (`resumed`/`already-seeded`).                                    |
| `--actor X is not an active Superuser with a security.managed membership` | The acting actor is not usable.                                           | Name a Superuser from `security_superuser_actors()`, or drop `--actor`.                        |
| `<actor> holds P, which no slice declares, so no role can grant it`       | The permission would be **lost**: it is in the array but in no catalogue. | Remove it with SQL, or declare it in a slice, then run again.                                  |
| `<actor> holds security.bootstrap`                                        | A seed capability no role can carry (D-51).                               | Finish or abandon the seed for that actor.                                                     |
| `<actor> holds N permissions, more than the 256 a role may grant`         | One role cannot carry the set.                                            | Split the actor's permissions by hand first.                                                   |
| `<actor> has a Subject whose state is suspended / unresolved`             | Managed access would deny everything the array allows.                    | Lift the suspension or repair the Subject first.                                               |
| `<actor> is a Superuser Subject whose membership is a legacy array`       | Managed access would give it every declared action.                       | Decide with SQL whether it should be a Superuser (set its membership to `{security.managed}`). |
| `feature security.enabled is disabled / not set` (exit 1, a refusal)      | The module is off for this tenant.                                        | Enable it deliberately; the tool will not.                                                     |

And what it reports without blocking:

- **A rule chain that depends on position order** (`warning: cohort …`). A cohort whose rules put an `include` before an
  `exclude`: an engine where the first matched rule wins (synapse.api) and Jarvis (any matching `exclude` wins) decide a
  subject matching both differently. The tool lists it and **never rewrites** a cohort; recreate such a chain by hand as a pair
  of cohorts if the position reading is the one you meant. If a cohort would change what a migrated actor may do, the
  per-actor check above leaves that actor on its array.
- **A member that already holds the marker beside other permissions** (`note:`). It is already managed (the array is not
  consulted) and is left exactly as it is.

## Rolling back

`--rollback <report>` needs only `JARVIS_ADMIN_URL`. For every actor the report says it moved (`flipped`, or `flipping` for a
run that died at that instant) it runs one `UPDATE … SET permissions = <previous array> WHERE permissions = {security.managed}`:

- the array comes back **exactly** as it was read, in its order and with its duplicates;
- a row that no longer holds exactly `{security.managed}` is **left as it is** and reported (changed since, or already back on
  its array); a row that is gone is **not re-created**: a rollback never re-admits an offboarded actor;
- an actor the report did not move (`planned`, `failed`, `blocked`) is not touched;
- the report is validated strictly first (kind, version, unique actor IDs, consistent mode and state, no array holding `security.managed` or `security.bootstrap`),
  and `--tenant`, when given, must match the report's tenant;
- the roles and Subjects stay. A legacy actor ignores them. A later apply by the same Superuser replays the role commands.

Running a rollback twice is safe: the second reports `already holds the previous array` and changes nothing (exit 0). Exit 1
means some actor's row could not be restored for another reason. A rollback is only meaningful soon after the apply: an actor
that was **offboarded and re-added** in between has a new `{security.managed}` row the rollback cannot tell from the migrated one.

## After a crash or a partial result

Use a **new** report path for each apply and keep every report. Reuse the same `--actor` when retrying so the role commands
replay their receipts. Receipts are scoped to the acting Superuser, so a different Superuser can create another role for
the same permission set.

| Where it stopped                              | State                                                                | The next run                                                                                         |
| --------------------------------------------- | -------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| before the report was written                 | nothing                                                              | starts again                                                                                         |
| after the report, before the roles            | the report (`applying`), nothing else                                | creates the roles                                                                                    |
| after the roles                               | roles, some Subjects                                                 | finds the **same roles** again (the commands are keyed by the permission set; no role is made twice) |
| between two actors                            | some actors flipped, the rest on their arrays                        | plans only the actors still on an array; the first report still undoes the first part                |
| between the `flipping` mark and the statement | the report says `flipping`, the row may or may not have been flipped | the actor is planned again if still on its array; a rollback of that report restores it either way   |

An actor reported `failed` was not flipped; the note says why (`the engine refused …`, `managed access would resolve
differently (gains: …; loses: …)`, `the membership changed while the tool ran`). Fix the cause and run again.

## Exit codes

| Code | Meaning                                                                                                                                                    |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | A plan with no blocker, a complete apply, or a rollback that left nothing unexplained.                                                                     |
| 1    | A refusal, a blocker (dry run), an apply that left some actor unmoved (`incomplete`), or a rollback that left an actor whose row had changed.              |
| 2    | A wrong invocation or environment, found **before any connection**: no admin URL, `--apply` without `--report`, an unknown option (there is no `--force`). |

## What it does not do

- It does not create the first Superuser (the seed), enable the feature, change `resource_grants`, or convert cohorts.
- It does not move a tenant in one transaction: roles and Subjects are engine commits, each flip is an admin commit; the
  report and the checks above are what make a partial run safe.
- A permission that is declared but held only by a **feature** the tenant has off is migrated like any other: the feature gate
  applies in both modes.
