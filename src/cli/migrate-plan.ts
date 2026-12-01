/**
 * The planning half of `security:migrate-managed` (docs/security-migrate.md, spec U10, D-60 to D-64): a pure
 * function from what the database and the engine hold to what the tool would do, with no connection and no write, so
 * the refusals ("a permission would be lost", "no Superuser") are unit-testable and the dry-run and the apply cannot
 * disagree about them.
 */
import { createHash } from "node:crypto";
import { managedAccessMarker } from "../contracts/context";
import type { SecurityRules } from "../contracts/security";
import type { SubjectState } from "../contracts/security-model";
import { maxRoleGrants } from "../contracts/security-roles";

/** The one-use seed capability: declared, but no role can carry it (D-51), so a legacy array holding it cannot be migrated. */
export const seedCapability = "security.bootstrap";

/** One membership row as the tool read it. The array keeps its stored order: rollback compares against it exactly. */
export type MemberRow = Readonly<{
  actor: string;
  permissions: readonly string[];
}>;

/** What the engine knows about an actor's existing live Subject. */
export type SubjectFacts = Readonly<{
  state: SubjectState | "unresolved";
  version: number;
  roleIds: readonly string[];
}>;

/** What the plan is made from. */
export type PlanInput = Readonly<{
  members: readonly MemberRow[];
  /** Actor ids (lower case) the database lists as the tenant's active Superusers. */
  superusers: readonly string[];
  /** The actions the slices declared (the engine's catalogue). */
  declared: ReadonlySet<string>;
  /** The tenant's live Subjects by actor id (lower case). */
  subjects: ReadonlyMap<string, SubjectFacts>;
}>;

/** One role the tool makes: one per distinct permission set. */
export type RoleSpec = Readonly<{
  /** The set as canonical JSON: the identity of the role. */
  key: string;
  /** Short digest of the key; it names the role and its idempotency keys. */
  digest: string;
  name: string;
  permissions: readonly string[];
}>;

/** What happens to one legacy actor. */
export type ActorPlan = Readonly<{
  actor: string;
  /** The stored array, in stored order: the rollback data. */
  previous: readonly string[];
  /** The role that stands for it; absent for an empty array, which needs no role. */
  roleKey?: string;
  subject: "create" | "existing";
}>;

/** Something that stops the apply, for one actor or for the tenant (`actor` absent). */
export type Blocker = Readonly<{ actor?: string; reason: string }>;

/** A cohort whose rule chain reads differently by position order than by the exclusion-wins rule (D-63). */
export type OrderFinding = Readonly<{
  cohortId: string;
  chain: readonly Readonly<{ key: string; then: "include" | "exclude" }>[];
  reason: string;
}>;

export type Plan = Readonly<{
  roles: readonly RoleSpec[];
  actors: readonly ActorPlan[];
  /** Actors whose membership already holds the marker: not touched, and not in the rollback data. */
  alreadyManaged: readonly string[];
  blockers: readonly Blocker[];
  notes: readonly string[];
}>;

/**
 * The set of a permission array: distinct entries in UTF-16 order (never locale order), so equal sets are one key.
 * @param permissions - A stored array.
 * @returns The sorted distinct entries.
 */
export function permissionSet(permissions: readonly string[]): string[] {
  return [...new Set(permissions)].sort();
}

/** The role a permission set stands for. */
export function roleOf(permissions: readonly string[]): RoleSpec {
  const set = permissionSet(permissions);
  const key = JSON.stringify(set);
  const digest = createHash("sha256").update(key).digest("hex").slice(0, 16);
  return {
    key,
    digest,
    name: `Legacy permissions ${digest.slice(0, 8)} (${set.length})`,
    permissions: set,
  };
}

function reasonsWhyLost(
  permissions: readonly string[],
  declared: ReadonlySet<string>,
): string[] {
  const reasons: string[] = [];
  const distinct = permissionSet(permissions);

  for (const permission of distinct) {
    if (permission === seedCapability) {
      reasons.push(
        `holds ${seedCapability}, the one-use seed capability no role can carry (finish or abandon the seed first)`,
      );
    } else if (!declared.has(permission)) {
      reasons.push(
        `holds ${permission}, which no slice declares, so no role can grant it and it would be lost`,
      );
    }
  }

  if (distinct.length > maxRoleGrants) {
    reasons.push(
      `holds ${distinct.length} permissions, more than the ${maxRoleGrants} a role may grant`,
    );
  }

  return reasons;
}

function planMember(
  member: MemberRow,
  superusers: ReadonlySet<string>,
  input: PlanInput,
  roles: Map<string, RoleSpec>,
  blockers: Blocker[],
): ActorPlan {
  const subject = input.subjects.get(member.actor);
  const reasons = reasonsWhyLost(member.permissions, input.declared);

  if (superusers.has(member.actor)) {
    reasons.push(
      "is a Superuser Subject whose membership is a legacy array: managed access would give it every grantable action",
    );
  }

  if (subject && subject.state !== "active") {
    reasons.push(
      `has a Subject whose state is ${subject.state}, which would deny everything its array allows`,
    );
  }

  for (const reason of reasons) {
    blockers.push({ actor: member.actor, reason });
  }

  const role = member.permissions.length
    ? roleOf(member.permissions)
    : undefined;

  if (role && !roles.has(role.key)) {
    roles.set(role.key, role);
  }

  return {
    actor: member.actor,
    previous: [...member.permissions],
    ...(role ? { roleKey: role.key } : {}),
    subject: subject ? "existing" : "create",
  };
}

/**
 * Decide what the migration would do. Nothing is guessed: an actor whose permissions a role cannot carry, a Subject
 * that is not active, and a tenant without a Superuser are blockers, and one blocker blocks the whole apply.
 * An array holding the marker is already managed, whatever else it holds (the array is never consulted in managed
 * mode), and an empty array gets a Subject and no role (D-60).
 * @param input - The memberships, the Superusers, the catalogue and the existing Subjects.
 * @returns The roles, the actor plans, the blockers and notes for the operator.
 */
export function planMigration(input: PlanInput): Plan {
  const blockers: Blocker[] = [];
  const notes: string[] = [];
  const alreadyManaged: string[] = [];
  const actors: ActorPlan[] = [];
  const roles = new Map<string, RoleSpec>();
  const superusers = new Set(input.superusers);

  if (!input.superusers.length) {
    blockers.push({
      reason:
        "the tenant has no Superuser: run npm run security:seed first (this tool never makes one)",
    });
  }

  const members = [...input.members].sort((left, right) =>
    left.actor < right.actor ? -1 : left.actor > right.actor ? 1 : 0,
  );

  for (const member of members) {
    if (member.permissions.includes(managedAccessMarker)) {
      alreadyManaged.push(member.actor);

      if (member.permissions.length > 1) {
        notes.push(
          `${member.actor} holds ${managedAccessMarker} beside other permissions; it is already managed and the array is not consulted, so it is left as it is`,
        );
      }

      continue;
    }

    actors.push(planMember(member, superusers, input, roles, blockers));
  }

  return {
    roles: [...roles.values()].sort((left, right) =>
      left.key < right.key ? -1 : left.key > right.key ? 1 : 0,
    ),
    actors,
    alreadyManaged,
    blockers,
    notes,
  };
}

/**
 * The cohorts whose rule chain depends on position order: an include rule that comes before an exclude rule. A
 * position-ordered engine lets the earlier include win; FlecsTs security lets any matching exclude win, so the
 * two readings differ for exactly these chains. They are reported, never rewritten (D-63).
 * @param cohorts - The stored rules of each cohort, by cohort id; a cohort without rules is absent from the findings.
 * @returns One finding per such cohort, in cohort id order.
 */
export function findOrderDependentCohorts(
  cohorts: ReadonlyMap<string, SecurityRules | undefined>,
): OrderFinding[] {
  const findings: OrderFinding[] = [];

  for (const [cohortId, rules] of [...cohorts].sort(([left], [right]) =>
    left < right ? -1 : left > right ? 1 : 0,
  )) {
    const chain = (rules ?? []).map(({ key, then }) => ({ key, then }));
    const firstInclude = chain.findIndex((rule) => rule.then === "include");
    const laterExclude = chain.findIndex(
      (rule, index) => index > firstInclude && rule.then === "exclude",
    );

    if (firstInclude >= 0 && laterExclude >= 0) {
      findings.push({
        cohortId,
        chain,
        reason: `include rule ${chain[firstInclude]?.key ?? ""} comes before exclude rule ${chain[laterExclude]?.key ?? ""}: first-match-by-position and exclusion-wins decide a subject matching both differently; map it by hand`,
      });
    }
  }

  return findings;
}
