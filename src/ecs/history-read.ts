import type { EntityId } from "../contracts/context";
import type { Component } from "./definition";
import { ValidationError } from "./errors";
import type { EntityHistoryEntry, EntityHistoryOp } from "./storage";

export type EntityHistoryReadOptions = Readonly<{
  limit?: number;
  beforeSequence?: number;
  permission?: string;
  allowedComponents?: readonly (Component | string)[];
  redactComponents?: readonly (Component | string)[];
}>;

/** Per-entity, per-component read decision of the actor (`restrictHistoryComponents`). */
export type HistoryComponentFilter = (
  entityId: EntityId,
  componentName: string,
) => Promise<boolean> | boolean;

/** The validated shape of a history read: what to ask storage for and how to trim the answer. */
export type HistoryRead = Readonly<{
  page: Readonly<{ limit?: number; beforeSequence?: number }>;
  permission?: string;
  allowedNames?: ReadonlySet<string>;
  redactNames?: ReadonlySet<string>;
}>;

function componentNames(
  items: readonly (Component | string)[],
  assertComponent: (item: Component) => void,
): Set<string> {
  const names = new Set<string>();

  for (const item of items) {
    if (typeof item === "string") {
      names.add(item);
    } else {
      assertComponent(item);
      names.add(item.name);
    }
  }

  return names;
}

/**
 * Validate history read options.
 * @param options - What the caller asked for.
 * @param assertComponent - Rejects a component definition the registry does not know.
 * @returns The page to request from storage and the names to allow or redact.
 */
export function planHistoryRead(
  options: EntityHistoryReadOptions | undefined,
  assertComponent: (item: Component) => void,
): HistoryRead {
  if (options?.limit !== undefined) {
    if (
      !Number.isSafeInteger(options.limit) ||
      options.limit < 1 ||
      options.limit > 1000
    ) {
      throw new ValidationError("history limit must be between 1 and 1000");
    }
  }

  if (options?.beforeSequence !== undefined) {
    if (
      !Number.isSafeInteger(options.beforeSequence) ||
      options.beforeSequence < 1
    ) {
      throw new ValidationError(
        "history beforeSequence must be a positive integer",
      );
    }
  }

  if (options?.permission !== undefined && !options.permission.trim()) {
    throw new ValidationError("history permission must be non-empty");
  }

  return {
    page: {
      ...(options?.limit !== undefined ? { limit: options.limit } : {}),
      ...(options?.beforeSequence !== undefined
        ? { beforeSequence: options.beforeSequence }
        : {}),
    },
    ...(options?.permission !== undefined
      ? { permission: options.permission }
      : {}),
    ...(options?.allowedComponents !== undefined
      ? {
          allowedNames: componentNames(
            options.allowedComponents,
            assertComponent,
          ),
        }
      : {}),
    ...(options?.redactComponents !== undefined
      ? {
          redactNames: componentNames(
            options.redactComponents,
            assertComponent,
          ),
        }
      : {}),
  };
}

function createComponentReader(
  id: EntityId,
  read: HistoryRead,
  filter: HistoryComponentFilter | undefined,
  filterComponents: boolean,
): (componentName: string) => Promise<boolean> {
  const { allowedNames, redactNames } = read;
  const decisions = new Map<string, boolean>();

  return async (componentName: string): Promise<boolean> => {
    if (!filterComponents) {
      return true;
    }

    const cached = decisions.get(componentName);

    if (cached !== undefined) {
      return cached;
    }

    let allowed = true;

    if (redactNames?.has(componentName)) {
      allowed = false;
    } else if (allowedNames !== undefined && !allowedNames.has(componentName)) {
      allowed = false;
    } else if (filter && !(await filter(id, componentName))) {
      allowed = false;
    }

    decisions.set(componentName, allowed);
    return allowed;
  };
}

function createTargetReader(
  mayReadTarget?: (targetId: EntityId) => Promise<boolean>,
): (targetId: EntityId) => Promise<boolean> {
  const targetDecisions = new Map<EntityId, boolean>();

  return async (targetId: EntityId): Promise<boolean> => {
    if (!mayReadTarget) {
      return true;
    }

    const cached = targetDecisions.get(targetId);

    if (cached !== undefined) {
      return cached;
    }

    const allowed = await mayReadTarget(targetId);
    targetDecisions.set(targetId, allowed);
    return allowed;
  };
}

async function filterEntryOps(
  ops: readonly EntityHistoryOp[],
  mayReadComponent: (componentName: string) => Promise<boolean>,
  canReadTarget: (targetId: EntityId) => Promise<boolean>,
): Promise<EntityHistoryOp[]> {
  const nextOps: EntityHistoryOp[] = [];

  for (const op of ops) {
    if (op.op === "setComponent" || op.op === "removeComponent") {
      if (await mayReadComponent(op.name)) {
        nextOps.push(op);
      }
    } else if (op.op === "setPair" || op.op === "removePair") {
      if (
        (await mayReadComponent(op.name)) &&
        (await canReadTarget(op.target))
      ) {
        nextOps.push(op);
      }
    } else if (op.op === "addEdge" || op.op === "removeEdge") {
      if (await canReadTarget(op.target)) {
        nextOps.push(op);
      }
    } else {
      nextOps.push(op);
    }
  }

  return nextOps;
}

/**
 * Drop the component ops, snapshot components, and edge/pair endpoints the actor may not read.
 */
export async function filterHistoryEntries(
  entries: EntityHistoryEntry[],
  id: EntityId,
  read: HistoryRead,
  filter: HistoryComponentFilter | undefined,
  mayReadTarget?: (targetId: EntityId) => Promise<boolean>,
): Promise<EntityHistoryEntry[]> {
  const filterComponents =
    filter !== undefined ||
    read.allowedNames !== undefined ||
    read.redactNames !== undefined;

  if (!filterComponents && !mayReadTarget) {
    return entries;
  }

  const mayReadComponent = createComponentReader(
    id,
    read,
    filter,
    filterComponents,
  );
  const canReadTarget = createTargetReader(mayReadTarget);
  const filtered: EntityHistoryEntry[] = [];

  for (const entry of entries) {
    const nextOps = await filterEntryOps(
      entry.ops,
      mayReadComponent,
      canReadTarget,
    );
    const nextSnapshot = await filterSnapshot(
      entry.snapshot,
      filterComponents,
      mayReadTarget !== undefined,
      mayReadComponent,
      canReadTarget,
    );
    filtered.push({
      ...entry,
      ops: nextOps,
      ...(nextSnapshot !== undefined ? { snapshot: nextSnapshot } : {}),
    });
  }

  return filtered;
}

async function filterSnapshot(
  snapshot: Readonly<Record<string, unknown>> | undefined,
  filterComponents: boolean,
  filterTargets: boolean,
  mayReadComponent: (componentName: string) => Promise<boolean>,
  canReadTarget: (targetId: EntityId) => Promise<boolean>,
): Promise<Readonly<Record<string, unknown>> | undefined> {
  if (!snapshot || typeof snapshot !== "object" || Array.isArray(snapshot)) {
    return snapshot;
  }

  const next: Record<string, unknown> = { ...snapshot };

  if (
    filterComponents &&
    "components" in snapshot &&
    typeof snapshot.components === "object" &&
    snapshot.components !== null &&
    !Array.isArray(snapshot.components)
  ) {
    const nextComponents: Record<string, unknown> = {};

    for (const [compName, compValue] of Object.entries(
      snapshot.components as Record<string, unknown>,
    )) {
      if (await mayReadComponent(compName)) {
        nextComponents[compName] = compValue;
      }
    }

    next.components = nextComponents;
  }

  if (filterTargets) {
    if (
      typeof snapshot.parentId === "string" &&
      !(await canReadTarget(snapshot.parentId))
    ) {
      next.parentId = null;
    }

    if (
      "edges" in snapshot &&
      typeof snapshot.edges === "object" &&
      snapshot.edges !== null &&
      !Array.isArray(snapshot.edges)
    ) {
      const nextEdges: Record<string, EntityId[]> = {};

      for (const [rel, rawTargets] of Object.entries(
        snapshot.edges as Record<string, unknown>,
      )) {
        if (!Array.isArray(rawTargets)) {
          continue;
        }

        const visible: EntityId[] = [];

        for (const target of rawTargets) {
          if (typeof target === "string" && (await canReadTarget(target))) {
            visible.push(target);
          }
        }

        if (visible.length) {
          nextEdges[rel] = visible;
        }
      }

      next.edges = nextEdges;
    }
  }

  return next;
}
