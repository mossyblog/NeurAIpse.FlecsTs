import { randomUUID } from "node:crypto";
import type { EntityId } from "../contracts/context";
import { entityIdSchema } from "../contracts/context";
import type { Component, Relationship } from "./definition";
import { Entity } from "./entity";
import { parsePath } from "./entity-path";
import { AccessError, InvariantError } from "./errors";
import { commitMutation, commitNamed } from "./mutation-core";
import { pair, Wildcard } from "./query";
import type { Pair } from "./query";
import type { StorageReadGateway } from "./read-gateway";
import { compareUtf16 } from "./shared";
import type { TxStateStore } from "./state-store";
import type { Transaction } from "./transaction";
import { internalStorageOf } from "./transaction-internals";

/**
 * Owns transaction-bound `Entity` handles, the default entity scope, and memoised pair descriptors
 * for one `Transaction`.
 */
export class TxEntityScope {
  readonly #handles = new WeakSet<Entity>();
  readonly #pairs = new Map<
    Component | Relationship,
    Map<EntityId | typeof Wildcard, Pair>
  >();
  #scope?: Entity;

  /** Issue a transaction-owned entity handle. */
  handle(tx: Transaction, id: EntityId): Entity {
    const entity = new Entity(id, tx);
    this.#handles.add(entity);
    return entity;
  }

  /** Reject handles created by another transaction. */
  valid(tx: Transaction, entity: Entity): void {
    tx.check();

    if (!this.#handles.has(entity)) {
      throw new InvariantError("foreign entity handle");
    }
  }

  /** Current default entity scope, if set. */
  getScope(): Entity | undefined {
    return this.#scope;
  }

  /** Update the default entity scope and return its previous value. */
  replaceScope(scope?: Entity): Entity | undefined {
    const previous = this.#scope;
    this.#scope = scope;
    return previous;
  }

  /** Return a memoised pair descriptor after validating definition and target. */
  pair(
    tx: Transaction,
    definition: Component | Relationship,
    target: Entity | EntityId | typeof Wildcard,
  ): Pair {
    tx.check();
    tx.assertDefinition(definition, definition.kind);

    if (target !== Wildcard && typeof target !== "string") {
      this.valid(tx, target);
    }

    const key =
      target === Wildcard
        ? Wildcard
        : typeof target === "string"
          ? entityIdSchema.parse(target)
          : target.id;
    let targets = this.#pairs.get(definition);

    if (!targets) {
      targets = new Map();
      this.#pairs.set(definition, targets);
    }

    let result = targets.get(key);

    if (!result) {
      result = pair(definition, target);
      targets.set(key, result);
    }

    return result;
  }
}

/** Create an anonymous or named-path entity within `tx`. */
export async function createTxEntity(
  tx: Transaction,
  name: string | undefined,
  parent: Entity | undefined,
  defaultScope: Entity | undefined,
): Promise<Entity> {
  const scopeParent = parent ?? defaultScope;

  if (scopeParent) {
    await tx.exists(scopeParent);
  }

  if (name !== undefined) {
    const { absolute, parts } = parsePath(name);
    let scope = absolute ? undefined : scopeParent?.id;

    for (const part of parts) {
      scope = await commitNamed(tx, part, scope);
    }

    return tx.handle(entityIdSchema.parse(scope));
  }

  // The id is allocated here so guards can check the generated identity (D5); the parent
  // rides on the create, so a scoped create is one write.
  const id = entityIdSchema.parse(randomUUID());
  await commitMutation(tx, {
    type: "create",
    entity: id,
    name: null,
    parent: scopeParent?.id ?? null,
  });
  return tx.handle(id);
}

/** Resolve an existing readable entity by id, throwing `not_found` when hidden or absent. */
export async function resolveEntityById(
  tx: Transaction,
  id: EntityId,
): Promise<Entity> {
  const checked = entityIdSchema.parse(id);

  if (!(await tx.readableExists(checked))) {
    throw new AccessError("not_found", "entity not found");
  }

  return tx.handle(checked);
}

/** Lock the owning rows of live transaction-bound handles in deterministic UTF-16 order. */
export async function lockTxEntities(
  tx: Transaction,
  state: TxStateStore,
  entities: readonly Entity[],
): Promise<boolean> {
  for (const entity of entities) {
    tx.valid(entity);
  }

  const ids = [...new Set(entities.map(({ id }) => id))].sort(compareUtf16);
  const locked = await internalStorageOf(tx).lockEntities(ids);
  state.invalidateReads();

  if (locked) {
    for (const id of ids) {
      state.markExists(id);
    }
  }

  return locked;
}

/** Cache-aware existence check backed by `StorageReadGateway`. */
export async function readTxEntityExists(
  state: TxStateStore,
  reads: StorageReadGateway,
  id: EntityId,
): Promise<boolean> {
  if (state.knownExists(id)) {
    return true;
  }

  const ok = await reads.entityExists(id);

  if (ok) {
    state.markExists(id);
  }

  return ok;
}

/** Cache-aware relationship targets lookup backed by `StorageReadGateway`. */
export async function readTxTargets(
  state: TxStateStore,
  reads: StorageReadGateway,
  source: EntityId,
  relationship: string,
): Promise<EntityId[]> {
  const known = state.knownEdges(source, relationship);

  if (known) {
    return [...known];
  }

  const ids = await reads.targets(source, relationship);
  state.setEdges(source, relationship, ids);
  return ids;
}
