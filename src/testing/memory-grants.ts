import { actorIdSchema } from "../contracts/context";
import type { VerifiedTenantContext } from "../contracts/context";
import { AccessError } from "../ecs/errors";
import type { StorageCapabilities } from "../ecs/storage";
import { memoryJournal, type MemoryJournal } from "./memory-journal";
import type { MemoryRow as Row } from "./memory-query";

const actorName =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Tenant- and actor-scoped in-memory grant registry with optional expiry. */
export class Grants {
  private entries = new Map<string, Map<string, number>>();

  add(
    context: VerifiedTenantContext,
    key: readonly string[],
    expiresAt = Infinity,
  ): void {
    const entries =
      this.entries.get(context.tenantId) ?? new Map<string, number>();
    entries.set(JSON.stringify([context.actorId, ...key]), expiresAt);
    this.entries.set(context.tenantId, entries);
  }

  has(context: VerifiedTenantContext, ...key: string[]): boolean {
    const expiry = this.entries
      .get(context.tenantId)
      ?.get(JSON.stringify([context.actorId, ...key]));
    return expiry !== undefined && expiry > Date.now();
  }

  clear(context: VerifiedTenantContext): void {
    this.entries.delete(context.tenantId);
  }
}

/** Whether a stored `Assignment` value counts as holding the Superuser role: manual, enabled, permanent, no choice. */
function holdsSuperuserAssignment(value: unknown): boolean {
  if (value === undefined) {
    return true;
  }

  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }

  const stored = value as Record<string, unknown>;
  const keys = new Set(["kind", "enabled", "choice", "approval"]);

  return (
    stored.kind === "manual" &&
    stored.enabled === true &&
    Object.keys(stored).every((key) => keys.has(key)) &&
    (stored.choice === undefined || stored.choice === "none") &&
    (stored.approval === undefined || stored.approval === "notRequired")
  );
}

/**
 * The Superuser predicate over the Double's own rows, written independently of the SQL in
 * `20261122010000_security_membership_provisioning.sql` and pinned against it by a shared scenario:
 * the live Subjects at `Security::Subject::<actor>` whose State is "active" and that Receive the
 * `Role`+`System` entity at `Security::Role::superuser` through an enabled, manual, permanent
 * assignment (no stored value is the default).
 * @param rows - One tenant's rows.
 * @returns The holders' actor ids, ascending.
 */
export function superuserActorsOf(rows: ReadonlyMap<string, Row>): string[] {
  const live = (name: string, parent: string | undefined) =>
    [...rows].find(
      ([, row]) =>
        row.name === name &&
        row.parent === parent &&
        row.archivedAt === undefined,
    )?.[0];
  const root = live("Security", undefined);
  const subjects = root === undefined ? undefined : live("Subject", root);
  const roles = root === undefined ? undefined : live("Role", root);
  const role = roles === undefined ? undefined : live("superuser", roles);
  const system = role === undefined ? undefined : rows.get(role);

  if (
    subjects === undefined ||
    role === undefined ||
    !system?.tags.has("Role") ||
    !system.tags.has("System")
  ) {
    return [];
  }

  return [...rows]
    .filter(
      ([, row]) =>
        row.parent === subjects &&
        row.archivedAt === undefined &&
        row.name !== undefined &&
        actorName.test(row.name) &&
        row.tags.has("Subject") &&
        row.values.get("State") === "active" &&
        row.edges.get("Receives")?.has(role) === true &&
        holdsSuperuserAssignment(
          row.values.get(JSON.stringify(["Assignment", role])),
        ),
    )
    .map(([, row]) => row.name as string)
    .sort();
}

/** Mutable capability state captured in a staged tenant snapshot. */
export type CapabilitySnapshot = {
  rows: Map<string, Row>;
  stream: MemoryJournal;
  events: { id: string; name: string; payload: unknown }[];
  members: Map<string, string[]>;
  visibility: number;
};

function buildMembershipAdmin(
  ctx: VerifiedTenantContext,
  staged: CapabilitySnapshot,
): NonNullable<StorageCapabilities["membershipAdmin"]> {
  const { rows, members } = staged;

  const requireSuperuser = () => {
    if (!superuserActorsOf(rows).includes(ctx.actorId.toLowerCase())) {
      throw new AccessError("forbidden");
    }
  };

  return {
    add: async (actor) => {
      const id = actorIdSchema.parse(actor).toLowerCase();
      requireSuperuser();

      if (members.has(id)) {
        return false;
      }

      members.set(id, ["security.managed"]);
      staged.visibility++;
      return true;
    },
    remove: async (actor) => {
      const id = actorIdSchema.parse(actor).toLowerCase();
      requireSuperuser();

      if (id === ctx.actorId.toLowerCase()) {
        throw new AccessError("forbidden");
      }

      const removed = members.delete(id);

      if (removed) {
        staged.visibility++;
      }

      return removed;
    },
    superuserActors: async () => superuserActorsOf(rows),
  };
}

/** Assemble the in-memory `StorageCapabilities` surface for one staged transaction. */
export function buildMemoryCapabilities(
  ctx: VerifiedTenantContext,
  staged: CapabilitySnapshot,
  features: ReadonlyMap<string, Set<string>>,
  operationGrants: Grants,
  extensions?: (
    ctx: VerifiedTenantContext,
    rows: ReadonlyMap<string, Row>,
  ) => Readonly<Record<string, unknown>>,
): StorageCapabilities {
  const { stream, events } = staged;
  const tenant = ctx.tenantId;
  const builtExtensions = extensions?.(ctx, staged.rows);

  return {
    streamJournal: memoryJournal(stream, ctx.actorId, {
      current: () => staged.visibility,
      bump: () => {
        staged.visibility++;
      },
    }),
    durableEvents: {
      enqueue: async (event) => {
        events.push(structuredClone(event));
      },
    },
    featureFlags: {
      featureEnabled: async (name) => features.get(tenant)?.has(name) ?? false,
    },
    operationAccess: {
      hasOperationAccess: async (permission, feature) =>
        operationGrants.has(ctx, permission, feature),
    },
    membershipAdmin: buildMembershipAdmin(ctx, staged),
    ...(builtExtensions && Object.keys(builtExtensions).length
      ? { extensions: Object.freeze({ ...builtExtensions }) }
      : {}),
  };
}
