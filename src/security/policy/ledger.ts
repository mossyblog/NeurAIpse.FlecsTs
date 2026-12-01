import {
  resolveAssignment,
  resolveGrant,
} from "../../contracts/security-model";
import type {
  Assignment,
  Grant,
  SubjectState,
} from "../../contracts/security-model";
import type { PermissionCatalogue } from "../../index";
import { bootstrapAction } from "../permissions";
import type { CohortExplanation, evaluateCohorts, Path } from "./cohorts";
import { malformed } from "./read";
import type { EdgeValues } from "./read";
import { decideAction, earliest, effectOf } from "./verdict";
import type { ActionEffect, Entry, EntrySource } from "./verdict";

/** Why a stored edge value could not be read; the action it concerns is denied (D-37). */
export type ResolutionError = Readonly<{
  code: "malformed_assignment" | "malformed_grant" | "malformed_hold";
  roleId?: string;
  action?: string;
}>;

/** What a Subject may do. */
export type SecurityDecision = Readonly<{
  state: SubjectState | "unresolved";
  cohorts: readonly CohortExplanation[];
  permissions: ReadonlyMap<string, readonly Path[]>;
  effects?: ReadonlyMap<string, ActionEffect>;
  errors?: readonly ResolutionError[];
}>;

export type ResolveOptions = Readonly<{
  /** The instant to decide at (millisecond precision, exclusive expiry). Defaults to the current time. */
  now?: Date;
  /** Drop expiring allows and keep expiring denies (the last-Superuser count, D-11). */
  permanentOnly?: boolean;
  /** The sealed catalogue, which a Superuser's decision lists (spec 5.6 step 2). */
  catalogue?: PermissionCatalogue;
}>;

type Collected = {
  entries: Entry[];
  blockedBy?: EntrySource;
};

/** Collects entries per action in first-seen order, so the decision lists actions in the order roles and holds reach them. */
export class Ledger {
  readonly byAction = new Map<string, Collected>();
  readonly errors: ResolutionError[] = [];
  readonly #reported = new Set<string>();

  of(action: string): Collected {
    let collected = this.byAction.get(action);

    if (!collected) {
      collected = { entries: [] };
      this.byAction.set(action, collected);
    }

    return collected;
  }

  block(action: string, source: EntrySource, error: ResolutionError): void {
    const collected = this.of(action);
    collected.blockedBy ??= source;
    const key = JSON.stringify(error);

    if (!this.#reported.has(key)) {
      this.#reported.add(key);
      this.errors.push(error);
    }
  }
}

export type Route = Readonly<{
  roleId: string;
  path: Path;
  assignment?: Assignment | typeof malformed;
}>;

export function decision(
  state: SecurityDecision["state"],
  cohorts: readonly CohortExplanation[],
  permissions: ReadonlyMap<string, readonly Path[]>,
  effects?: ReadonlyMap<string, ActionEffect>,
  errors?: readonly ResolutionError[],
): SecurityDecision {
  return {
    state,
    cohorts,
    permissions,
    ...(effects?.size ? { effects } : {}),
    ...(errors?.length ? { errors } : {}),
  };
}

function groupByAction(
  permissionIds: readonly string[],
  actions: ReadonlyMap<string, string>,
): [string, string[]][] {
  const grouped = new Map<string, string[]>();

  for (const permissionId of permissionIds) {
    const action = actions.get(permissionId);

    if (action) {
      grouped.set(action, [...(grouped.get(action) ?? []), permissionId]);
    }
  }

  return [...grouped].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

function holdsRole(assignment: Assignment): boolean {
  return (
    assignment.enabled &&
    assignment.kind === "manual" &&
    assignment.choice !== "optOut"
  );
}

/** Every role route of a Subject: its enabled-or-not direct roles in order, then the roles of each included cohort. */
export function routesOf(
  directRoles: readonly string[],
  assignments: EdgeValues<Assignment>,
  included: ReturnType<typeof evaluateCohorts>["included"],
): Route[] {
  return [
    ...directRoles.map(
      (roleId): Route => ({
        roleId,
        path: { roleId, includedBy: [] },
        assignment: assignments.get(roleId),
      }),
    ),
    ...included.flatMap((cohort) =>
      cohort.roleIds.map(
        (roleId): Route => ({
          roleId,
          path: {
            roleId,
            cohortId: cohort.cohortId,
            includedBy: cohort.includedBy,
          },
        }),
      ),
    ),
  ];
}

/** A role's grants as entries: the assignment and the grant edge both have to be enabled and unexpired. */
export function addRoleEntries(
  ledger: Ledger,
  route: Route,
  granted: readonly string[],
  values: EdgeValues<Grant>,
  actions: ReadonlyMap<string, string>,
): void {
  const assignment =
    route.assignment === malformed
      ? malformed
      : resolveAssignment(route.assignment);

  for (const [action, targets] of groupByAction(granted, actions)) {
    if (assignment === malformed) {
      ledger.block(action, "role", {
        code: "malformed_assignment",
        roleId: route.roleId,
        action,
      });
      continue;
    }

    targets.forEach((target, index) => {
      const stored = values.get(target);

      if (stored === malformed) {
        ledger.block(action, "role", {
          code: "malformed_grant",
          roleId: route.roleId,
          action,
        });
        return;
      }

      const grant = resolveGrant(stored);
      const expiresAt = earliest(assignment.expiresAt, grant.expiresAt);
      ledger.of(action).entries.push({
        effect: grant.effect,
        source: "role",
        enabled: holdsRole(assignment) && grant.enabled,
        ...(expiresAt === undefined ? {} : { expiresAt }),
        ...(index === 0 ? { path: route.path } : {}),
      });
    });
  }
}

/** The Subject's own `Holds` edges as personal entries. */
export function addPersonalEntries(
  ledger: Ledger,
  holds: readonly string[],
  values: EdgeValues<Grant>,
  actions: ReadonlyMap<string, string>,
): void {
  for (const [action, targets] of groupByAction(holds, actions)) {
    for (const target of targets) {
      const stored = values.get(target);

      if (stored === malformed) {
        ledger.block(action, "personal", { code: "malformed_hold", action });
        continue;
      }

      const grant = resolveGrant(stored);
      ledger.of(action).entries.push({
        effect: grant.effect,
        source: "personal",
        enabled: grant.enabled,
        ...(grant.expiresAt === undefined
          ? {}
          : { expiresAt: grant.expiresAt }),
      });
    }
  }
}

/** Decide each collected action; the allowed ones become the permissions, the rest only leave a trace in `effects`. */
export function settle(
  state: SecurityDecision["state"],
  cohorts: readonly CohortExplanation[],
  ledger: Ledger,
  options: ResolveOptions,
): SecurityDecision {
  const now = (options.now ?? new Date()).toISOString();
  const permissions = new Map<string, Path[]>();
  const effects = new Map<string, ActionEffect>();

  for (const [action, collected] of ledger.byAction) {
    if (action === bootstrapAction) {
      continue;
    }

    const verdict = decideAction(
      collected.entries,
      collected.blockedBy,
      now,
      options.permanentOnly ?? false,
    );
    const effect = effectOf(verdict);

    if (effect) {
      effects.set(action, effect);
    }

    if (verdict.allowed) {
      permissions.set(action, verdict.paths);
    }
  }

  return decision(state, cohorts, permissions, effects, ledger.errors);
}
