# `@mossyblog/flecs-ts/security` — Technical Specification

`@mossyblog/flecs-ts/security` implements a standalone, multi-tenant Role-Based Access Control (RBAC) vertical slice (`securitySlice`) on top of `@mossyblog/flecs-ts`. It replaces static permission arrays in `flecs.memberships` with ECS-managed Subjects, Roles, Cohorts, Ordered Access Rules, Opt-in/Opt-out Choices, Direct Holds, and Delegation Ceilings, backed by PostgreSQL Row-Level Security (RLS) and `SECURITY DEFINER` membership provisioning.

For core ECS internals and ownership-scoped guard rules, see [ecs-core.md](../architecture/ecs-core.md). For step-by-step slice authoring, see [modules.md](../modules.md).

---

## 1. Exports & Composition

- **`@mossyblog/flecs-ts/security`** (`src/security-entry.ts`): exports `securitySlice`, `securityVocabulary`, `securityComponents`, `registerSecurityComponent`, `registerSecurityDefinitions`, `buildSecurityFeature`, `buildSecurityRoutes`, `containersNeedingRepair`, `loadCohorts`, `recordSecurityFacts`, `everyoneRoleLabel`, and path helpers (`securityRootPath`, `securitySubjectPath`, `securitySuperuserRolePath`, `securityEveryoneRolePath`, `securityPermissionPath`, `securityContainerPaths`, `securityRootContainerPath`, `securitySubjectContainerPath`, `securityRoleContainerPath`, `securityPermissionContainerPath`).
- **`@mossyblog/flecs-ts/contracts/security`** (`src/contracts/security-index.ts`): exports all security Zod schemas, TypeScript input/output types, and the frozen `securityRoutes` array.
- **`@mossyblog/flecs-ts/security/cli`** (`src/cli/index.ts`): exports programmatic bootstrap (`seedSecurity`, `runSeedCli`), legacy migration (`migrateTenant`, `rollbackMigration`, `runMigrateCli`), and planning/reporting helpers.

To mount the slice in a host application, merge `securityVocabulary` into your approved vocabulary via `extendVocabulary(securityVocabulary, appComponents)` and include `securitySlice` in `createEcsEngine({ modules: [securitySlice, ...], vocabulary })`. `securitySlice` sets `provisionsMembership: true` and binds the platform's `managedPolicy` resolver. All security commands and administrative reads require the `security.enabled` feature flag (`flecs.features`) and operate in managed mode when the caller's membership row holds `["security.managed"]` (`managedAccessMarker`); `GET /api/security/me` runs via `memberRead` without gating on `security.enabled` so any verified tenant member can inspect their own resolved access and feature flags.

---

## 2. RBAC Data Model (Entities, Tags, Components & Edges)

### 2.1 Protected Path Hierarchy & System Entities

Four path segments carry the `Container` tag (`protectChildren`), preventing non-security slices or direct entity mutations from attaching children or restoring containers:

| Path | Tags | Purpose |
| --- | --- | --- |
| `Security` | `Container` | Tenant security root container (`securityRootContainerPath`). |
| `Security::Root` | `Root` | Per-tenant concurrency anchor locked for Superuser & lifecycle invariants (`securityRootPath`). |
| `Security::Subject` | `Container` | Parent container for all tenant Subjects (`securitySubjectContainerPath`). |
| `Security::Subject::<actor>` | `Subject` | Subject entity keyed by canonical lowercase actor UUID (`securitySubjectPath`). |
| `Security::Role` | `Container` | Parent container for system roles (`securityRoleContainerPath`). |
| `Security::Role::superuser` | `Role`, `System` | Immutable built-in `Superuser` role (`Label: "Superuser"`, `securitySuperuserRolePath`). |
| `Security::Role::everyone` | `Role`, `System` | Immutable built-in `Everyone` role applied to all active Subjects (`Label: "Everyone"`, `securityEveryoneRolePath`). |
| `Security::Permission` | `Container` | Parent container for materialized Permissions (`securityPermissionContainerPath`). |
| `Security::Permission::<action>` | `Permission` | Tenant entity for one declared action (`securityPermissionPath`), created lazily via `ensurePermission`. |
| *(unnamed)* | `Role` | Custom tenant role entities. |
| *(unnamed)* | `Cohort` | Dynamic rule-driven role assignment groups. |
| *(unnamed)* | `AccessRule` | Ordered scope-based allow/deny override rules. |

### 2.2 Tags & Relationships

- **Tags (`8`):** `Subject`, `Role`, `Cohort`, `Permission`, `Root`, `System`, `Container`, `AccessRule`.
- **Relationships (`6` plus built-in `ChildOf`):**

| Relationship | Direction | Pair Value Component | Semantics |
| --- | --- | --- | --- |
| `Receives` | `Subject -> Role` | `Assignment` (optional; omitted means manual enabled permanent) | Direct role assignment, opt-in request, or opt-out declaration. |
| `Assigns` | `Cohort -> Role` | `CohortAssignment` (optional; omitted means direct member) | Role(s) conferred or made opt-in eligible by a cohort. |
| `Grants` | `Role -> Permission` | `Grant` (optional; omitted means enabled permanent allow) | Permission grant or explicit deny carried by a role (max `256` grants per role). |
| `Holds` | `Subject -> Permission` | `Grant` (optional; omitted means enabled permanent allow) | Personal permission override held directly on a Subject. |
| `Delegates` | `Subject -> Permission` | *(none)* | Delegation ceiling defining which actions a non-Superuser administrator may hand out. |
| `AppliesTo` | `AccessRule -> Role \| Cohort \| Subject \| Everyone` | *(none)* | Target bound to an ordered `AccessRule` (Superuser role is never a valid target). |

### 2.3 Reviewed Components

Every component is frozen in `securityComponents` (`src/security/vocabulary.ts`) alongside shared optimistic concurrency `Version` (`versionComponent`):

| Component | Schema & Constraints |
| --- | --- |
| `Label` | Trimmed string, 1–200 characters. |
| `State` | `"active" \| "invited" \| "suspended"`. |
| `SubjectSchedule` | `{ startsAt?, offboardAt?, offboardReason? }` using canonical UTC instants `YYYY-MM-DDTHH:mm:ss.sssZ` (`offboardAt > startsAt`). |
| `Attributes` | Strict map of tracked subject directory facts (`department`, `employment`, `assignment`, `level`, `contractor`, `startedAt`, `email`, `jobTitle`, `team`, `site`). |
| `Policy` | Array of up to `64` rules (`maxCohortRules`), each with unique `[A-Za-z][A-Za-z0-9-]*` `key`, `when: "all" \| "any"`, 1–16 criteria (`maxRuleCriteria`), and `then: "include" \| "exclude"`. |
| `RolePolicy` | `{ include?, exclude?, optIn?, approvalRequired?, autoJoin? }` attaching rule-driven membership directly to a non-system Role. |
| `CohortAssignment` | `{ kind: "member" \| "optIn", approval: "notRequired" \| "required", defaultOptedIn: boolean }` (default `{ kind: "member", approval: "notRequired", defaultOptedIn: false }`). |
| `Assignment` | `{ kind: "manual" \| "choice", enabled, expiresAt?, choice?: "none" \| "optIn" \| "optOut", approval?: "notRequired" \| "pending" \| "approved" \| "rejected", requestedAt?, decidedAt? }`. |
| `Grant` | `{ effect: "allow" \| "deny", enabled, expiresAt? }` (default `{ effect: "allow", enabled: true }`). |
| `Action` | Dotted lowercase identifier `/^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$/`, excluding `"security.managed"`. |
| `AccessRuleSpec` | `{ effect: "allow" \| "deny", priority: 0..100000, scope, verbs?, expiresAt?, note? }` where `scope` is `{ kind: "all" }`, `{ kind: "area", area }`, `{ kind: "module", area, module }`, `{ kind: "resource", area, module, resource }`, or `{ kind: "action", action }`, and `verbs` filters up to `8` standardized verbs (`view`, `create`, `edit`, `delete`, `approve`, `export`, `import`, `configure`). |
| `Version` | Non-negative integer incremented on every write for optimistic concurrency (`stale_version` `409`). |

### 2.4 Security Permissions

`securitySlice` declares 9 actions in `securityPermissions` (all gated by feature flag `security.enabled`):

| Action | Verb | Purpose |
| --- | --- | --- |
| `security.preview` | `view` | Query/inspect Subjects, Roles, Cohorts, Access Rules, Choices, Catalogue, Holders, Attention, Search, Audit, and Explain/Preview. |
| `security.configure` | `configure` | Register and save Roles, Cohorts, and ordered `AccessRule`s. |
| `security.suspend` | `edit` | Suspend or reactivate a Subject (`PUT /api/security/subjects/:actor/suspension`). |
| `security.users.save` | `create` | Provision a Subject + tenant membership and save Subject `Attributes` (Superuser only for Subject creation/facts). |
| `security.users.delete` | `delete` | Offboard a Subject and remove its tenant membership (Superuser only). |
| `security.users.assign` | `edit` | Assign/remove Roles, save/remove direct Holds, and manage opt-in/opt-out Choices within ceiling. |
| `security.delegation.save` | `configure` | Replace a Subject's `Delegates` ceiling (Superuser only). |
| `security.containers.repair` | `configure` | Repair missing, archived, or untagged `Security*` container segments (Superuser only). |
| `security.bootstrap` | `configure` | One-shot CLI bootstrap capability. Never granted by `managedPolicy` or any role/hold/rule/ceiling. |

---

## 3. Effective Access Resolution Algorithm

When a tenant member's `flecs.memberships.permissions` contains `"security.managed"`, `PostgresAdapter` / `PolicyStorage` delegates authorization to `securitySlice.managedPolicy` (`explainPermissions` in `src/security/policy/resolve.ts` and `explainAccessCheck` in `src/security/policy/explain.ts`).

### Step 1: Subject Lookup & Effective Lifecycle State

1. Locate the Subject at `Security::Subject::<lowercase-actor>` under live `Security` and `Security::Subject` containers.
2. Compute `effectiveSubjectState(storedState, schedule, now)`:
   - Missing Subject, missing `State`, or malformed `SubjectSchedule` -> `"unresolved"` (all actions denied).
   - `State === "suspended"` or `schedule.offboardAt <= now` -> `"suspended"` (all actions denied).
   - `schedule.startsAt > now`, or `State === "invited"` with no `startsAt` -> `"invited"` (all actions denied).
   - Otherwise -> `"active"` (including `"invited"` once `startsAt <= now` and before `offboardAt`).

### Step 2: Superuser Fast-Path

Check `superuserRoleOf(read, definitions, subject, now)`: the active, non-archived Subject at `Security::Subject::<lowercase-actor>` receives live `Security::Role::superuser` (`Role` + `System`) via an enabled, manual, permanent `Assignment` (`expiresAt` absent, `choice` absent or `"none"`, `approval` absent or `"notRequired"`), with `Security`, `Security::Subject`, and `Security::Role` containers live.

If true, every declared non-bootstrap action in the sealed `PermissionCatalogue` is allowed immediately through the Superuser path. `"security.bootstrap"` is always excluded.

### Step 3: Role Membership Resolution (`resolveSubjectRoles`)

For an active non-Superuser Subject:

1. **Direct `Receives` edges:** Collect enabled, unexpired manual edges (`choice !== "optOut"`). Track `optOut` role IDs and active approved/pending `optIn` choices.
2. **Cohort evaluation (`evaluateCohorts`):** Evaluate each `Cohort`'s `Policy` rules against the Subject's `Attributes` using `@mossyblog/flecs-ts/rules`:
   - Exclusion-wins: any matching `exclude` rule defeats all `include` rules regardless of order.
   - Fail-closed unresolved excludes: any `"unresolved"` `exclude` rule prevents cohort inclusion.
   - Included cohorts contribute their `Assigns` roles (skipping any `System` role and any role the Subject opted out of): `kind: "member"` joins directly; `kind: "optIn"` marks the role eligible and joins only if `defaultOptedIn: true` or the Subject holds an approved/notRequired `optIn` choice.
3. **`RolePolicy` evaluation:** Non-system Roles carrying `RolePolicy` are evaluated against the Subject's facts:
   - Any matching or unresolved `exclude` rule blocks membership and removes opt-in eligibility.
   - Matching `include` with `autoJoin !== false` joins the role (unless opted out).
   - Matching `optIn` marks the role eligible and joins if an approved `optIn` choice exists (unless opted out).
4. **Built-in `Everyone` role:** If `Security::Role::everyone` is live, it is added with `"everyone"` provenance.

### Step 4: Legacy Grants & Personal Holds (`decideAction`)

Collect `Grant` values from every active role's `Grants` edges (folding assignment enablement/expiry via `earliest(assignment.expiresAt, grant.expiresAt)`) and the Subject's direct `Holds` edges:

- An entry is active when `enabled === true` and `(expiresAt === undefined || expiresAt > now)`. In `permanentOnly` mode (used for last-Superuser checks), expiring allows are dropped while active expiring denies remain enforced.
- Malformed `Assignment`, `Grant`, or `Holds` values fail closed (`malformed_assignment`, `malformed_grant`, `malformed_hold`) and block that action from that source.
- **Role baseline (`roleGrant`):** Allowed iff at least one active role entry allows the action and **zero** active role entries deny it.
- **Personal holds (`personalHold`):** If one or more active personal holds exist for the action, **exactly one** active personal hold must exist and it must be `"allow"` (multiple active holds fail closed).

### Step 5: Ordered `AccessRule` Precedence & Default Deny

Non-expired `AccessRule`s matching the candidate action (`matchingCatalogueActions` over `scope` and optional `verbs`, always excluding `security.bootstrap`) are merged with the baseline verdicts in strict tier precedence (`evaluateAccessRulesForAction`). Within each rule group, rules are sorted ascending by `(priority, path ?? id)` in UTF-16 order and **later matching rules overwrite earlier ones**:

1. `Everyone` ordered rules (`everyoneRule`, `source: "role"`)
2. Role `Grants` baseline verdict (`roleGrant`, `source: "role"`)
3. `Cohort` and `Role` ordered rules (`cohortRule` / `roleRule`, `source: "role"`)
4. Personal `Holds` baseline verdict (`personalHold`, `source: "personal"`)
5. Personal `Subject` ordered rules (`personalRule`, `source: "personal"`)
6. Default deny (`default`) when no tier decided the action.

Interactive `Why` inspection (`POST /api/security/access/check`) runs `explainAccessCheck` over this exact pipeline and returns `{ allowed, state, decidedBy, steps, evaluatedAt }`. Non-Superuser explain/preview responses redact cohorts and cohort-derived paths on which the caller lacks `security.preview` resource access.

---

## 4. Delegation Ceiling & Anti-Elevation Invariants

`securitySlice` enforces defense-in-depth invariants across both command pre-checks (`checkInput`/`checkResult`), locked write handlers (`openAccess`/`openLockedWrite`), and the slice mutation guard (`evaluateSecurityWrite`):

1. **Self-isolation:** No actor — including a Superuser — may modify their own Subject's `State`, `Receives`, `Holds`, `Delegates`, archive/restore/destruct, or approve their own opt-in choice. The sole permitted self-mutation is requesting an `optIn` or recording an `optOut` on an eligible non-system role (`allowsSelfChoiceWrite`).
2. **Delegation ceiling (`Delegates`):** Only a Superuser may configure a Subject's `Delegates` edges (`security.delegation.save`), and never on themselves. For any non-Superuser administrator, `authorityOf` restricts:
   - **Role grants & assignments:** All actions granted by a role (before and after edit) must lie within the caller's `Delegates` ceiling.
   - **Direct holds & `Permission` materialization:** Target actions must be declared in `PermissionCatalogue` and inside the caller's ceiling.
   - **Cohorts:** Every role currently or newly assigned by the cohort must stay within the caller's ceiling; system roles cannot be assigned by cohorts.
   - **Ordered `AccessRule`s:** Every action matched by `spec.scope` + `spec.verbs` (before and after edit) must stay within the caller's ceiling, and `security.bootstrap` is always forbidden.
   - **Reactivation (`mayReactivate`):** Only a Superuser may reactivate a Subject holding a `System` role; non-Superusers may reactivate only if every action held by that Subject across its roles, direct holds, and ceiling lies within the caller's ceiling.
   - Narrowing a ceiling never retroactively revokes previously granted roles or holds, and prevents further edits outside the narrowed ceiling.
3. **Anti-widening vetoes (`refusesElevation`):** Non-Superusers cannot widen grants on any role they themselves receive (directly or via an active cohort), cannot edit a cohort that covers them now or under the planned rules, and cannot register, edit, archive, or restore an `AccessRule` targeting themselves, `Everyone`, a role they receive, or a cohort that covers them.
4. **System & Root immutability:** `Security::Root` and `System` roles (`Superuser`, `Everyone`) cannot be mutated or archived through administration endpoints. `Superuser` may only be created by `security.bootstrap` when zero Superusers exist; `Everyone` is initialized lazily on first rule assignment (`ensureEveryoneRole`).
5. **Last-Superuser survivor invariant:** Under a `Security::Root` row lock (`lockSecurity`), any command that suspends, immediately schedules offboarding for, offboards, disables, expires, or removes the `Superuser` role from a Superuser verifies `requireSurvivor` (at least one active, permanent Superuser remains). Violating it fails with `409` `last_superuser`.
6. **Active-subject grant rule:** A suspended or invited Subject retains existing edges for removal/cleanup, but cannot receive new roles, holds, or expanded delegations until active.
7. **Protected containers & residue checks:** `Security`, `Security::Subject`, `Security::Role`, and `Security::Permission` carry `Container` (`protectChildren`); restoring a container or staging an archived Subject fails closed if any residual access edges, facts, or schedule remain (`holdsResidue`).
8. **Visibility invalidation:** Every mutating security command calls `session.invalidateVisibility()`, atomically bumping `flecs.stream_heads` so `projectionCache` entries and active SSE watch streams invalidate on commit.

---

## 5. PostgreSQL Membership Provisioning (`flecs_provisioner` & `FS001`–`FS003`)

Runtime database connections run as `flecs_runtime` (`NOSUPERUSER`, `NOBYPASSRLS`), which has **no** direct `INSERT`, `UPDATE`, or `DELETE` privileges on `flecs.memberships`, `flecs.features`, or `flecs.resource_grants`, and is constrained by `membership_actor` / `grant_actor` RLS policies so it can only `SELECT` its own actor rows (`flecs.actor_id`).

Core migration `migrations/001_flecs_core.sql` provisions:

- **`flecs_provisioner` (`NOLOGIN`):** Least-privilege role owning the provisioning functions, granted `USAGE` on `flecs`, `SELECT/INSERT/DELETE` on `flecs.memberships`, `SELECT/DELETE` on `flecs.resource_grants`, `SELECT` on `flecs.entities`/`tags`/`components`/`edges`/`pair_values`, and `SELECT/INSERT/UPDATE` on `flecs.stream_heads`.
- **Restrictive RLS fences:**
  - `membership_provisioner_insert` (`FOR INSERT TO flecs_provisioner`): enforces `permissions = ARRAY['security.managed']::text[]`.
  - `membership_provisioner_delete` (`FOR DELETE TO flecs_provisioner`): enforces `actor_id <> nullif(current_setting('flecs.actor_id', true), '')::uuid`.
  - `resource_grant_provisioner_delete` (`FOR DELETE TO flecs_provisioner`): prevents deleting the caller's own resource grants.
- **SQL functions (all schema-qualified with `SET search_path = pg_catalog, flecs, pg_temp`):**
  - `flecs.security_superuser_actors() RETURNS SETOF uuid` (`STABLE`): returns canonical UUIDs of live active Superuser Subjects in the current `flecs.tenant_id`.
  - `flecs.security_membership_add(p_actor uuid) RETURNS boolean` (`SECURITY DEFINER`, owned by `flecs_provisioner`): verifies caller is an active Superuser (`FS001`), then inserts `(tenant_id, p_actor, ARRAY['security.managed']::text[])` with `ON CONFLICT DO NOTHING` (existing legacy rows stay untouched until migrated).
  - `flecs.security_membership_remove(p_actor uuid) RETURNS boolean` (`SECURITY DEFINER`, owned by `flecs_provisioner`): verifies caller is an active Superuser (`FS001`), caller is not targeting self (`FS002`), and target is not an active Superuser (`FS003`), then deletes target's `flecs.resource_grants` and `flecs.memberships` rows in the current tenant.

`membershipAdmin(c, db?)` (`src/postgres/membership-admin.ts`) binds the client via `bindSchemaClient` and executes inside the command's transaction, translating custom SQLSTATEs (`FS001`, `FS002`, `FS003`, or overrides from `PostgresSchemaConfig.refusalSqlStates`) into `AccessError("forbidden")`, ensuring ordinary `42501` RLS/privilege bugs always surface loudly.

---

## 6. HTTP Endpoints (`/api/security/*`)

All `/api/security/*` routes require `Authorization: Bearer <token>` and `X-Tenant-Id: <uuid>`. Routes marked **Idem** require `Idempotency-Key` and include `409` `idempotency_conflict` alongside `commonErrors` (`400` `validation_failed`, `401` `unauthenticated`, `403` `forbidden` / `membership_revoked` / `feature_disabled`, `404` `not_found`, `409` `storage_conflict` / `entity_path_conflict`, `502` `identity_bad_response`, `503` `identity_unavailable`). Write routes using optimistic locking also declare `409` `stale_version`.

### 6.1 Subjects & Self-Inspection

| Method | Path | Contract Name | Permission | Idem | Status & Extra Errors |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/api/security/me` | `security.self.inspect` | *(any tenant member)* | No | `200` (`SecurityMe`: own roles, permissions, denies, features, catalogue) |
| `POST` | `/api/security/subjects` | `security.subjects.save` | `security.users.save` | Yes | `201` (`subject_exists: 409`, `stale_version: 409`) |
| `GET` | `/api/security/subjects` | `security.subjects.query` | `security.preview` | No | `200` (paginated `limit` 1..100, `cursor`) |
| `GET` | `/api/security/subjects/:actor` | `security.subjects.explain` | `security.preview` | No | `200` (`SecurityExplanation`) |
| `GET` | `/api/security/subjects/:actor/detail` | `security.subjects.detail` | `security.preview` | No | `200` (`SecuritySubjectDetail`) |
| `POST` | `/api/security/subjects/:actor/preview` | `security.subjects.preview` | `security.preview` | No | `200` (`SecurityExplanation` with hypothetical cohort rules) |
| `PUT` | `/api/security/subjects/:actor/facts` | `security.facts.save` | `security.users.save` | Yes | `200` (`stale_version: 409`) |
| `PUT` | `/api/security/subjects/:actor/suspension` | `security.subjects.suspend` | `security.suspend` | Yes | `200` (`stale_version: 409`, `last_superuser: 409`) |
| `DELETE` | `/api/security/subjects/:actor` | `security.subjects.offboard` | `security.users.delete` | Yes | `200` (`stale_version: 409`, `last_superuser: 409`) |

### 6.2 Roles & Cohorts

| Method | Path | Contract Name | Permission | Idem | Status & Extra Errors |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/security/roles` | `security.roles.register` | `security.configure` | Yes | `201` (`stale_version: 409`) |
| `PUT` | `/api/security/roles/:roleId` | `security.roles.save` | `security.configure` | Yes | `200` (`stale_version: 409`) |
| `GET` | `/api/security/roles` | `security.roles.query` | `security.preview` | No | `200` |
| `GET` | `/api/security/roles/:roleId` | `security.roles.detail` | `security.preview` | No | `200` (`SecurityRoleDetail`) |
| `POST` | `/api/security/cohorts` | `security.cohorts.register` | `security.configure` | Yes | `201` (`stale_version: 409`) |
| `PUT` | `/api/security/cohorts/:cohortId` | `security.cohorts.save` | `security.configure` | Yes | `200` (`stale_version: 409`) |
| `GET` | `/api/security/cohorts` | `security.cohorts.query` | `security.preview` | No | `200` |
| `GET` | `/api/security/cohorts/:cohortId` | `security.cohorts.detail` | `security.preview` | No | `200` (`SecurityCohortDetail`) |

### 6.3 Assignments, Direct Holds, Delegation Ceilings & Choices

| Method | Path | Contract Name | Permission | Idem | Status & Extra Errors |
| --- | --- | --- | --- | --- | --- |
| `PUT` | `/api/security/subjects/:actor/roles/:roleId` | `security.assignments.save` | `security.users.assign` | Yes | `200` (`assignment_exists: 409`, `last_superuser: 409`) |
| `DELETE` | `/api/security/subjects/:actor/roles/:roleId` | `security.assignments.remove` | `security.users.assign` | Yes | `200` (`last_superuser: 409`) |
| `PUT` | `/api/security/subjects/:actor/permissions/:action` | `security.holds.save` | `security.users.assign` | Yes | `200` (`assignment_exists: 409`) |
| `DELETE` | `/api/security/subjects/:actor/permissions/:action` | `security.holds.remove` | `security.users.assign` | Yes | `200` |
| `PUT` | `/api/security/subjects/:actor/delegation` | `security.delegations.save` | `security.delegation.save` | Yes | `200` |
| `POST` | `/api/security/subjects/:actor/choices/opt-in` | `security.choices.requestOptIn` | `security.users.assign` | Yes | `200` (`choice_not_eligible: 409`) |
| `POST` | `/api/security/subjects/:actor/choices/opt-out` | `security.choices.recordOptOut` | `security.users.assign` | Yes | `200` |
| `POST` | `/api/security/subjects/:actor/choices/:roleId/decision` | `security.choices.decideApproval` | `security.users.assign` | Yes | `200` (`choice_not_pending: 409`) |
| `GET` | `/api/security/choices` | `security.choices.query` | `security.preview` | No | `200` |

### 6.4 Ordered Access Rules, Discovery, Audit & Maintenance

| Method | Path | Contract Name | Permission | Idem | Status & Extra Errors |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/api/security/rules` | `security.rules.register` | `security.configure` | Yes | `201` (`stale_version: 409`) |
| `POST` | `/api/security/rules/reorder` | `security.rules.reorder` | `security.configure` | Yes | `200` (1–200 items, returns `{ ids }`) |
| `PUT` | `/api/security/rules/:ruleId` | `security.rules.save` | `security.configure` | Yes | `200` (`stale_version: 409`) |
| `DELETE` | `/api/security/rules/:ruleId` | `security.rules.remove` | `security.configure` | Yes | `200` (`stale_version: 409`) |
| `GET` | `/api/security/rules` | `security.rules.query` | `security.preview` | No | `200` |
| `GET` | `/api/security/catalogue` | `security.catalogue.query` | `security.preview` | No | `200` |
| `GET` | `/api/security/permissions/:action/holders` | `security.holders.query` | `security.preview` | No | `200` |
| `GET` | `/api/security/modules/:module/access` | `security.modules.access` | `security.preview` | No | `200` |
| `POST` | `/api/security/access/check` | `security.access.check` | `security.preview` | No | `200` (`AccessCheckResult` trace) |
| `GET` | `/api/security/attention` | `security.attention.summary` | `security.preview` | No | `200` |
| `GET` | `/api/security/search` | `security.directory.search` | `security.preview` | No | `200` |
| `POST` | `/api/security/preview/hypothetical` | `security.preview.hypothetical` | `security.preview` | No | `200` (`SecurityExplanation`) |
| `GET` | `/api/security/audit` | `security.audit.query` | `security.preview` | No | `200` |
| `POST` | `/api/security/maintenance/containers` | `security.maintenance.repair` | `security.containers.repair` | Yes | `200` |

---

## 7. Seed & Migrate CLIs (`@mossyblog/flecs-ts/security/cli`)

Two out-of-band CLI and programmatic engines bridge PostgreSQL `flecs.memberships` and managed ECS security:

- **Bootstrap Superuser (`seedSecurity` / `runSeedCli`):** Uses `FLECS_ADMIN_URL` + `FLECS_RUNTIME_URL` under advisory lock `hashtextextended('<gucPrefix>.security.seed:<tenant>', 0)` (default `'flecs.security.seed:<tenant>'`) to atomically ensure `security.enabled`, grant temporary `{security.bootstrap}`, invoke `security.bootstrap.tryGenerateSeed` over `flecs_runtime`, and compare-and-set the row to `{security.managed}`. Supports `--recover` when zero active Superusers remain, as well as `--schema`, `--runtime-role`, `--guc-prefix`, and programmatic `db?: PostgresSchemaConfig`. See [docs/security-seed.md](../security-seed.md).
- **Legacy Membership Migration (`migrateTenant` / `rollbackMigration` / `runMigrateCli`):** Defaults to dry-run planning, blocks on undeclared permissions or inactive/Superuser legacy rows, groups distinct legacy arrays into deterministic SHA-256 roles (`<=256` grants), repairs containers (`security.containers.repair`), verifies exact effective permission set parity via `managedPolicy` before compare-and-set flipping each actor to `{security.managed}`, and writes an exclusive `0600` JSON report enabling exact `--rollback`. Accepts `--schema`, `--runtime-role`, `--guc-prefix`, and programmatic `db?: PostgresSchemaConfig`. See [docs/security-migrate.md](../security-migrate.md).
