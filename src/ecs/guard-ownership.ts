/**
 * Guard ownership (ecs-core.md D12): which slice's guards decide which mutation.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import type { EntityId, VerifiedTenantContext } from "../contracts/context";
import { childOfName, isAName } from "./definition";
import type { Definition } from "./definition";
import { AccessError, InvariantError } from "./errors";
import {
  createOwnershipLedger,
  protectChildren,
  shareDefinition,
  unowned,
} from "./guard-ownership-ledger";
import type { GuardOwnership, OwnershipLedger } from "./guard-ownership-ledger";
import type { Guard, Mutation } from "./mutation";
import type { GuardTransaction } from "./read-transaction";
import { txPairTargets } from "./store-reads";
import { unwrapHandle } from "./transaction-capability";

export { createOwnershipLedger, protectChildren, shareDefinition };
export type { GuardOwnership, OwnershipLedger };

/** A slice guard bound to the raw guard transaction; the slice's `GuardContext` is built inside. */
export type BoundSliceGuard = (
  context: VerifiedTenantContext,
  mutation: Mutation,
  tx: GuardTransaction,
) => Promise<boolean> | boolean;

/** One slice's name and the guards that grant its mutations (empty: it can be written by nobody). */
export type SliceGuards = Readonly<{
  name: string;
  guards: readonly BoundSliceGuard[];
}>;

/** The slice a write is attributed to; `undefined` outside any slice (a `Workspace` command). */
const issuing = new AsyncLocalStorage<string | undefined>();

/** Run `work` as a command issued by `slice` (or unattributed when `undefined`). */
export function runAsSlice<T>(
  slice: string | undefined,
  work: () => Promise<T>,
): Promise<T> {
  return slice === issuing.getStore() ? work() : issuing.run(slice, work);
}

/** The slice a write staged right now is attributed to, or `undefined` outside any slice. */
export function attributedSlice(): string | undefined {
  return issuing.getStore();
}

/** Run slice-registered observer/system work attributed to `slice` (ecs-core.md D12). */
export async function runRegistered<T>(
  slice: string,
  work: () => T | Promise<T>,
): Promise<T> {
  return issuing.run(slice, async () => work());
}

async function hasComponentPair(
  tx: GuardTransaction,
  handle: Awaited<ReturnType<GuardTransaction["entityById"]>>,
  entity: EntityId,
  definition: Extract<Definition, { kind: "component" }>,
): Promise<boolean> {
  const raw = unwrapHandle(tx);

  if (raw) {
    return (await txPairTargets(raw, entity, definition.name)).length > 0;
  }

  return (await handle.pairs(definition)).length > 0;
}

async function presentOwners(
  ownership: GuardOwnership,
  tx: GuardTransaction,
  entity: EntityId,
): Promise<ReadonlySet<string>> {
  const owners = new Set<string>();

  if (!(await tx.entityExists(entity))) {
    return owners;
  }

  const handle = await tx.entityById(entity);

  for (const [definition, owner] of ownership.carriers()) {
    if (owners.has(owner)) {
      continue;
    }

    if (definition.kind === "tag") {
      if (await handle.owns(definition)) {
        owners.add(owner);
      }
    } else if (definition.kind === "relationship") {
      if ((await handle.targets(definition)).length > 0) {
        owners.add(owner);
      }
    } else if (
      (await handle.owns(definition)) ||
      (await hasComponentPair(tx, handle, entity, definition))
    ) {
      owners.add(owner);
    }
  }

  return owners;
}

async function isaTargetOwners(
  ownership: GuardOwnership,
  tx: GuardTransaction,
  target: EntityId,
): Promise<ReadonlySet<string>> {
  const owners = new Set<string>();
  const raw = unwrapHandle(tx);
  const visited = new Set<EntityId>();
  const stack: EntityId[] = [target];

  while (stack.length) {
    const current = stack.pop();

    if (current === undefined || visited.has(current)) {
      continue;
    }

    visited.add(current);

    for (const owner of await presentOwners(ownership, tx, current)) {
      owners.add(owner);
    }

    if (raw && (await raw.txEntityExists(current))) {
      for (const base of await raw.txTargets(current, isAName)) {
        if (!visited.has(base)) {
          stack.push(base);
        }
      }
    }
  }

  return owners;
}

async function currentParentOf(
  tx: GuardTransaction,
  entity: EntityId,
): Promise<EntityId | undefined> {
  const raw = unwrapHandle(tx);

  if (!raw || !(await raw.txEntityExists(entity))) {
    return undefined;
  }

  const [parent] = await raw.txTargets(entity, childOfName);
  return parent;
}

async function guardiansOf(
  ownership: GuardOwnership,
  tx: GuardTransaction,
  parent: EntityId,
): Promise<ReadonlySet<string>> {
  const guardians = new Set<string>();
  const marked = ownership.parentGuards();

  if (!marked.length || !(await tx.entityExists(parent))) {
    return guardians;
  }

  const handle = await tx.entityById(parent);

  for (const [tag, owner] of marked) {
    if (!guardians.has(owner) && (await handle.owns(tag))) {
      guardians.add(owner);
    }
  }

  return guardians;
}

function unclassified(mutation: never): never {
  throw new InvariantError(
    `guard ownership does not classify ${JSON.stringify(mutation)}`,
  );
}

type OwnershipContext = Readonly<{
  slices: readonly SliceGuards[];
  ownership: GuardOwnership;
  tx: GuardTransaction;
}>;

function slicesInOrder(
  slices: readonly SliceGuards[],
  names: ReadonlySet<string>,
): readonly string[] {
  return slices.filter((s) => names.has(s.name)).map((s) => s.name);
}

function issuerSlices(slices: readonly SliceGuards[]): readonly string[] {
  const name = issuing.getStore();
  return name === undefined
    ? slices.filter((s) => s.guards.length).map((s) => s.name)
    : [name];
}

async function entityOwnersOf(
  ctx: OwnershipContext,
  entity: EntityId,
): Promise<readonly string[]> {
  const present = await presentOwners(ctx.ownership, ctx.tx, entity);
  return present.size
    ? slicesInOrder(ctx.slices, present)
    : issuerSlices(ctx.slices);
}

async function childEdgeOwnersOf(
  ctx: OwnershipContext,
  child: EntityId,
  parent: EntityId,
): Promise<readonly string[]> {
  const guardians = await guardiansOf(ctx.ownership, ctx.tx, parent);

  if (!guardians.size) {
    return entityOwnersOf(ctx, child);
  }

  const name = issuing.getStore();

  if (name === undefined || !guardians.has(name)) {
    return [];
  }

  return slicesInOrder(
    ctx.slices,
    new Set([...(await entityOwnersOf(ctx, child)), ...guardians]),
  );
}

async function edgeOwnersOf(
  ctx: OwnershipContext,
  mutation: Extract<Mutation, { type: "addEdge" | "removeEdge" }>,
): Promise<readonly string[]> {
  const { ownership } = ctx;

  if (!ownership.structural(mutation.relationship)) {
    const owner = ownership.definitionOwner(mutation.relationship);
    return ownership.shared(mutation.relationship)
      ? entityOwnersOf(ctx, mutation.entity)
      : owner === undefined
        ? []
        : [owner];
  }

  if (mutation.relationship.name === childOfName) {
    return childEdgeOwnersOf(ctx, mutation.entity, mutation.target);
  }

  if (mutation.relationship.name === isAName) {
    const sourceOwners = await entityOwnersOf(ctx, mutation.entity);
    const targetOwners = await isaTargetOwners(
      ownership,
      ctx.tx,
      mutation.target,
    );
    return targetOwners.size
      ? slicesInOrder(ctx.slices, new Set([...sourceOwners, ...targetOwners]))
      : sourceOwners;
  }

  return entityOwnersOf(ctx, mutation.entity);
}

async function destructOrRenameOwnersOf(
  ctx: OwnershipContext,
  entity: EntityId,
): Promise<readonly string[]> {
  if (ctx.ownership.parentGuards().length) {
    const parent = await currentParentOf(ctx.tx, entity);

    if (parent !== undefined) {
      return childEdgeOwnersOf(ctx, entity, parent);
    }
  }

  return entityOwnersOf(ctx, entity);
}

async function decidingSlices(
  ctx: OwnershipContext,
  mutation: Readonly<Mutation>,
): Promise<readonly string[]> {
  const { ownership, slices } = ctx;
  const owned = (owner: string | undefined): readonly string[] =>
    owner === undefined ? [] : [owner];
  const written = (definition: Definition, entity: EntityId) =>
    ownership.shared(definition)
      ? entityOwnersOf(ctx, entity)
      : owned(ownership.definitionOwner(definition));

  switch (mutation.type) {
    case "addTag":
    case "removeTag":
      return written(mutation.tag, mutation.entity);
    case "setComponent":
    case "removeComponent":
    case "removePair":
      return written(mutation.component, mutation.entity);
    case "addEdge":
    case "removeEdge":
      return edgeOwnersOf(ctx, mutation);
    case "publishView":
      return ownership.viewOwner(mutation.view) === undefined
        ? issuerSlices(slices)
        : owned(ownership.viewOwner(mutation.view));
    case "destruct":
    case "rename":
      return destructOrRenameOwnersOf(ctx, mutation.entity);
    case "archive":
    case "restore":
    case "emit":
      return entityOwnersOf(ctx, mutation.entity);
    case "create":
    case "enqueue":
    case "invalidateVisibility":
      return issuerSlices(slices);
    default:
      return unclassified(mutation);
  }
}

/** Compose slice guards by ownership so only owning slices can authorize mutations. */
export function composeSliceGuards(
  slices: readonly SliceGuards[],
  extraGuards: readonly Guard[] = [],
  ownership: GuardOwnership = unowned,
): Guard {
  const byName = new Map(slices.map((slice) => [slice.name, slice]));

  return async (context, mutation, tx) => {
    const deciding = await decidingSlices({ slices, ownership, tx }, mutation);

    if (!deciding.length) {
      throw new AccessError("forbidden");
    }

    for (const name of deciding) {
      let granted = false;

      for (const check of byName.get(name)?.guards ?? []) {
        if (await check(context, mutation, tx)) {
          granted = true;
          break;
        }
      }

      if (!granted) {
        throw new AccessError("forbidden");
      }
    }

    for (const extra of extraGuards) {
      await extra(context, mutation, tx);
    }
  };
}
