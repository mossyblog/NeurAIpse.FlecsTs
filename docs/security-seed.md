# Seeding the first Superuser

`npm run security:seed` gives one tenant its first **Superuser**: the user who can create other users and grant them
roles, direct permissions and delegation ceilings. It is the only way to start a tenant's security module, and it is
deliberately not part of the running API. Design of record: `docs/specs/security-module.md` §5.4, decisions D-2 and
D-50 to D-54.

## Who runs it, and what it needs

The **operator**: whoever holds the deployment's admin database credential. The API never holds it, so nothing
reachable over HTTP can do what this command does.

| Needed                  | Where                                                                                                                        |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `JARVIS_ADMIN_URL`      | Environment. The admin role (the one that applied the migrations). Required; the seed never falls back to the runtime role.  |
| `JARVIS_RUNTIME_URL`    | Environment. The restricted `jarvis_runtime` role, the same URL the API uses. The seed's ECS work runs as this role.         |
| `--tenant <uuid>`       | The tenant to seed.                                                                                                          |
| `--actor <uuid>`        | The id the identity provider returns for the person who becomes the Superuser. Not an email: Jarvis keys users by actor id.  |
| `--name <text>`         | Optional display name of that user (1 to 200 characters, default `Superuser`).                                               |
| `--recover`             | Optional: assert that the tenant has **no** Superuser (see "Recovery").                                                      |
| migration `20261122010000_security_membership_provisioning.sql` | Applied. The seed reads `jarvis.security_superuser_actors()`, which that migration adds. |

Keep both URLs out of shell history and logs. The seed never prints them.

```sh
export JARVIS_ADMIN_URL='postgres://<admin role>:<password>@<host>:5432/<database>'
export JARVIS_RUNTIME_URL='postgres://jarvis_runtime:<password>@<host>:5432/<database>'
npm run security:seed -- --tenant 3f1c0a52-8d7e-4b0e-9a55-1b3f5d9c7e21 --actor 7bd6208f-4a8c-498a-b906-f6a43b282985 --name "Scott Owner"
```

`npm run security:seed` compiles first (`tsc`) and then runs `dist/examples/security-seed.js`; the `--` is npm's, and
everything after it is the seed's. A successful first run prints the four changes it made:

```text
changed: enabled feature security.enabled
changed: granted membership {security.bootstrap} to 7bd6208f-4a8c-498a-b906-f6a43b282985
changed: created the Superuser Subject of 7bd6208f-4a8c-498a-b906-f6a43b282985 (command security.bootstrap)
changed: replaced membership {security.bootstrap} with {security.managed}: the capability is spent
security:seed seeded (tenant 3f1c0a52-8d7e-4b0e-9a55-1b3f5d9c7e21)
```

### Exit codes

| Code | Meaning                                                                                                                                                       |
| ---- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0    | `seeded`, `resumed` (a crashed run was finished) or `already-seeded` (nothing changed).                                                                       |
| 1    | A refusal or a failure after the database was looked at. The message says why and what, if anything, changed.                                                 |
| 2    | A wrong invocation or environment, found **before any connection** is made: no `JARVIS_ADMIN_URL`, malformed ids, an unknown option, both URLs naming one role. |

Supply each flag at most once. Repeated flags are usage errors (exit 2).

## What it does

One process, three separate commits, under one session-level advisory lock per tenant (so two seeds queue, and a killed
process releases it):

1. **Admin:** give `--actor` the one-use capability, the membership `{security.bootstrap}`. If `security.enabled` has no
   row it is inserted as enabled; an explicit `false` is **never flipped**.
2. **Runtime role:** use `security.bootstrap.tryGenerateSeed(context, plan, key)` on the feature from `buildApplicationEngine`. The receipt command is `security.bootstrap`. A verifier inside
   the process knows one random credential and answers it with `--actor`; the adapter accepts only contexts it issued
   through that, so there is no way to reach the command from outside. The command first makes sure the four path segments
   `Security`, `Security::Subject`, `Security::Role` and `Security::Permission` exist, are live and carry the `Container` tag
   (`ensureSecurityContainers`: a command of another module can then neither archive, rename nor put an entity under them),
   then creates `Security::Root`, the system
   role `Superuser` and `--actor`'s Subject (state `active`, version 0) with a permanent `Receives` edge, under a lock on
   the Root. `entity_history` records the command `security.bootstrap` with `--actor`.
3. **Admin:** compare-and-set the membership from exactly `{security.bootstrap}` to `{security.managed}`, only while the
   database lists the actor as a Superuser. The capability is spent: it exists nowhere afterwards.

Before step 1 the seed reads the tenant, and **it decides from that and nothing else**:

| Active Superusers in the tenant   | `--actor`'s membership                    | The seed                                                                                              |
| --------------------------------- | ----------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| none                              | absent, `{}` or exactly `{security.bootstrap}` | runs steps 1 to 3                                                                                |
| none                              | anything else                             | **refuses** (exit 1): it never overwrites an existing member's permissions                            |
| `--actor` is the only one         | exactly `{security.bootstrap}`            | **finishes** step 3 only (`resumed`): a run was killed between steps 2 and 3                          |
| one or more, none as in the row above | any                                   | **no-op**, exit 0 (`already-seeded`), no write at all; a stale `{security.bootstrap}` row is reported as a warning |

Re-running is always safe, after any crash:

| Where the run died            | What is left                                                    | The next run                              |
| ----------------------------- | --------------------------------------------------------------- | ----------------------------------------- |
| before step 1 commits         | nothing, or the `security.enabled` row                          | starts again                              |
| after step 1                  | membership `{security.bootstrap}`, no Superuser                 | repeats step 1 (same value), then 2 and 3 |
| after step 2                  | the Superuser, membership `{security.bootstrap}`                | `resumed`: step 3 only                    |
| after step 3                  | the Superuser, membership `{security.managed}`                  | `already-seeded`                          |

When the command in step 2 fails, the seed takes the capability back (it deletes the row it made, or restores the empty
one it found) and exits 1, so a refusal does not leave a standing capability behind. It never takes it back from an
actor that is a Superuser by then: a failure does not prove the command rolled back (a commit whose acknowledgement was
lost is retried and refused), so the row is left as it is, the message says so, and the next run finishes the job
(`resumed`).

## What it refuses, and what to do

| Message contains                                       | Why                                                                                          | What to do                                                                                                   |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `JARVIS_ADMIN_URL is required`                         | The admin credential is not in the environment.                                              | Export it. There is no fallback.                                                                             |
| `same role and database`                               | Both URLs name one role on one database (the runtime role is not an admin).                  | Use the admin role for `JARVIS_ADMIN_URL`.                                                                   |
| `may not write memberships and features`               | The admin URL connects as a role that cannot write them (for example `jarvis_runtime`).      | Use the admin role.                                                                                          |
| `must be the restricted jarvis_runtime role`           | The runtime URL is an owner, superuser or bypass-RLS role.                                   | Use the `jarvis_runtime` URL.                                                                                |
| `jarvis.security_superuser_actors() is missing`        | The U3 migration has not been applied by this admin role.                                    | Apply `20261122010000_security_membership_provisioning.sql` as the migrating role.                           |
| `already holds other permissions`                      | `--actor` is a member with permissions the seed will not replace.                            | Choose another actor, or decide with SQL what that membership should become, then run the seed again.        |
| `feature security.enabled is disabled`                 | An operator set `security.enabled` to false.                                                 | Enable it deliberately (`UPDATE jarvis.features SET enabled = true ...`), then run again. The seed will not. |
| `--recover is only for a tenant with no Superuser`     | You passed `--recover`, and the tenant has a Superuser.                                      | Drop `--recover`. There is no flag that works while a Superuser exists.                                      |
| `no --force`                                           | `--force` does not exist.                                                                    | Nothing: the seed never overwrites a member and never adds a second Superuser.                               |
| `--security-only is not implemented`                   | See "Limits".                                                                                | Drop the flag.                                                                                               |
| `another seed of tenant ... is running`                | A seed of the same tenant held the lock for 60 seconds.                                      | Wait for it, then run again.                                                                                 |
| `the command security.bootstrap failed (...)`          | The engine refused: for example the actor already has a live Subject, or an archived one that still holds a role or grant. | Read the message; remove the leftover with admin SQL or seed another actor. The message reports whether the capability was taken back, was already present or was left in place for recovery. |

## Recovery

`--recover` exists for a tenant that has **lost every Superuser** (for example an operator archived the Subject by
editing rows). It runs exactly the first row of the table above, and it is refused outright, with exit 1, when the
tenant still has a Superuser; without the flag the same situation ends as a no-op with exit 0. Nothing else changes: the
tenant's `Security::Root` and role are reused, the four path segments are tagged and restored if archived, and the seed makes a
new Subject for `--actor`, or restores its archived Subject when it holds no role assignment, direct grant, delegation ceiling or stored facts. An entity that something
else put on the path of the role or of `--actor`'s Subject is never adopted: the seed is refused and writes nothing, and the
operator removes the squatter with admin SQL. A segment archived while the Subjects below it are intact is not repaired by the seed
(restoring it would bring the old Superusers back, which the seed refuses); ask the database operator to verify the old holders and restore the container with admin SQL. Container restoration and Subject creation inside the refused seed are rolled back together. A second Superuser in a healthy tenant is only ever made by an
existing Superuser, in the application.

## After the seed: what the Superuser can do

The Superuser authenticates the way every user does (through the identity provider; the membership `{security.managed}`
sends the decision to the security module) and then, over HTTP:

* `POST /api/security/subjects` with `{ "actor": "<uuid>", "name": "<text>", "roleIds": ["<role id>"] }` creates a user:
  a Subject and that user's tenant membership, in one transaction. Naming the system role (its id is in the Superuser's
  own `roleIds`, from `GET /api/security/subjects`) makes a second Superuser.
* `GET /api/security/subjects`, `GET /api/security/catalogue` list users and the declared actions.
* `DELETE /api/security/subjects/<actor>` offboards a user and removes the membership.
* `POST /api/security/roles`, `PUT /api/security/subjects/<actor>/roles/<roleId>`, `PUT /api/security/subjects/<actor>/permissions/<action>` and
  `PUT /api/security/subjects/<actor>/delegation` create roles and give a user roles, direct allows or denies and a ceiling.
  Every route is in [docs/api/security.md](api/security.md).

`security.bootstrap` is declared (the catalogue lists it, never materialised in a tenant) but no Superuser, role or
delegation ever holds it: it exists only as the membership row the seed writes and then replaces.

## Checking the result

Run as the admin role, for the tenant and actor you seeded:

```sql
-- exactly one Superuser, the actor you passed
BEGIN;
SELECT set_config('jarvis.tenant_id', '<tenant>', true);
SELECT actor_id FROM jarvis.security_superuser_actors();
COMMIT;

-- the membership is the managed marker and the capability is gone
SELECT actor_id, permissions FROM jarvis.memberships WHERE tenant_id = '<tenant>' AND actor_id = '<actor>';
SELECT actor_id FROM jarvis.memberships WHERE tenant_id = '<tenant>' AND 'security.bootstrap' = ANY (permissions);  -- no rows

-- the audit trail
SELECT command, actor_id, count(*) FROM jarvis.entity_history
 WHERE tenant_id = '<tenant>' AND command = 'security.bootstrap' GROUP BY 1, 2;
```

## A tenant seeded before the containers were protected

The `Container` tag on `Security`, `Security::Subject`, `Security::Role` and `Security::Permission` (D-66) is written by this
seed, so a tenant seeded by an older version has none, and the seed cannot add it: it is a no-op for a tenant that has a
Superuser, and `--recover` is refused while one exists. When the seed ends `already-seeded` it counts the four containers (a
read-only look through the admin connection) and, if any is missing, archived or untagged, prints one `warning:` line saying
so; it writes nothing. The repair is the Superuser's command `security.containers.repair` (D-67), exposed as route `security.maintenance.repair`: `POST
/api/security/maintenance/containers` with an empty body, or the first step of `npm run security:migrate-managed --apply`
([managed migration runbook](security-migrate.md)). It is idempotent and never brings an old Superuser back; a tenant whose `Security`,
`Security::Subject` or `Security::Role` container was archived has no Superuser, so only an operator can recover it. The seed checks whether restoration would revive an existing Superuser under the Root lock.

## Limits

* **`--security-only` is not implemented.** The spec records it as an option (D-14): a Superuser that holds only
  `security.*` actions. A Superuser here holds every declared action, as in synapse.api's "Super Admin". The flag is
  refused with exit 2 rather than accepted and ignored, because an operator who believed a Superuser was narrowed when
  it was not would be worse off. D-54 says what an implementation needs.
* One tenant per run. Seed another tenant by running the command again with its id.
* The seed is not an upgrade tool: tenants that already have legacy memberships are brought onto managed access by the
  legacy tenant tool (`npm run security:migrate-managed`, `docs/security-migrate.md`), which needs the Superuser this command makes.
