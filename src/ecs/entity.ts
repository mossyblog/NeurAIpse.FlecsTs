import type { EntityId } from "../contracts/context";
import { entityIdSchema } from "../contracts/context";
import type { Component, Relationship, Tag } from "./definition";
import type { PathFormat, PathOptions } from "./entity-path";
import {
  hasEntity,
  hasEntityDirect,
  readableEntityTargets,
  readEntityComponent,
  readEntityPairs,
  readEntityPath,
  visitEntityChildren,
} from "./entity-reads";
import { enumerateEntityType } from "./entity-type";
import type { EntityTypeEntry } from "./entity-type";
import {
  addEntityMember,
  addEntityPath,
  componentSlot,
  ensureEntityComponent,
  removeEntityMember,
  setEntityComponent,
} from "./entity-writes";
import { ValidationError } from "./errors";
import { commitClear, commitMutation } from "./mutation-core";
import { OnAdd, OnRemove, OnSet, validateEvent } from "./observer";
import type { EcsEvent } from "./observer";
import type { Wildcard } from "./query";
import { txGetEntityName, txIsArchived } from "./store-reads";
import type { Transaction } from "./transaction";

export type MutableComponent<T> = Readonly<{
  get(): Promise<T>;
  set(value: T): Promise<void>;
}>;

export class Entity {
  readonly #id: EntityId;
  readonly #tx: Transaction;

  /** Bind an immutable entity identity to its issuing transaction. */
  constructor(id: EntityId, tx: Transaction) {
    this.#id = id;
    this.#tx = tx;
    Object.freeze(this);
  }

  get id(): EntityId {
    return this.#id;
  }

  /** Read this entity's scoped name in the current transaction. */
  async getName(): Promise<string | undefined> {
    return this.#tx.run(async () => {
      await this.#tx.existsReadable(this);
      return txGetEntityName(this.#tx, this.id);
    });
  }

  /** Render a named path relative to an ancestor or using the supplied root prefix. */
  async getPath(options: PathOptions = {}): Promise<string | undefined> {
    return this.#tx.run(() => readEntityPath(this.#tx, this, options));
  }

  /** Rename this entity within its current parent scope. Null clears its name. */
  async setName(name: string | null): Promise<void> {
    return this.#tx.mutate(async () => {
      await this.#tx.exists(this);
      await commitMutation(this.#tx, {
        type: "setName",
        entity: this.id,
        name,
      });
    });
  }

  /** Assign a path to this identity, creating missing parent segments. */
  async addPath(
    path: string,
    parent?: Entity,
    format?: PathFormat,
  ): Promise<this> {
    await this.#tx.mutate(() =>
      addEntityPath(this.#tx, this, path, parent, format),
    );
    return this;
  }

  /** Check whether this transaction-owned entity identity still exists. */
  async isAlive(): Promise<boolean> {
    return this.#tx.run(async () => {
      this.#tx.valid(this);
      return this.#tx.readableExists(this.id);
    });
  }

  /** Check whether this entity has been soft-deleted (`archived_at` set). */
  async isArchived(): Promise<boolean> {
    return this.#tx.run(async () => {
      await this.#tx.existsReadable(this);
      return txIsArchived(this.#tx, this.id);
    });
  }

  /** Soft-delete this entity so default queries exclude it while preserving data and history. */
  async archive(): Promise<void> {
    return this.#tx.mutate(async () => {
      await this.#tx.exists(this);
      await commitMutation(this.#tx, { type: "archive", entity: this.id });
    });
  }

  /** Restore a previously archived entity so queries include it again. */
  async restore(): Promise<void> {
    return this.#tx.mutate(async () => {
      await this.#tx.exists(this);
      await commitMutation(this.#tx, { type: "restore", entity: this.id });
    });
  }

  /** Emit a custom event immediately to observers matching the current state. */
  async emit(event: EcsEvent, payload?: unknown): Promise<void> {
    await this.#tx.run(async () => {
      validateEvent(event);

      if (event === OnAdd || event === OnSet || event === OnRemove) {
        throw new ValidationError("cannot emit a built-in mutation event");
      }

      await this.#tx.exists(this);
      await commitMutation(this.#tx, {
        type: "emit",
        entity: this.id,
        event,
        payload: structuredClone(payload),
      });
    });
  }

  /** Guard and delete this entity. Repeated destruction has no effect. */
  async destruct(): Promise<void> {
    return this.#tx.mutate(async () => {
      this.#tx.valid(this);
      await commitMutation(this.#tx, { type: "destruct", entity: this.id });
    });
  }

  /** Delete each direct child and its descendants while preserving this entity. */
  async deleteChildren(): Promise<void> {
    return this.#tx.mutate(async () => {
      await this.#tx.exists(this);
      await commitMutation(this.#tx, {
        type: "destruct",
        entity: this.id,
        children: true,
      });
    });
  }

  /** Remove this entity's own IDs and name while keeping its identity alive. */
  async clear(): Promise<void> {
    return this.#tx.mutate(async () => {
      await this.#tx.exists(this);
      await commitClear(this.#tx, this.id);
    });
  }

  /** Guard and add a tag, component default, or relationship edge. */
  async add(
    kind: Tag | Relationship | Component,
    target?: Entity,
  ): Promise<void> {
    return this.#tx.mutate(() => addEntityMember(this.#tx, this, kind, target));
  }

  /** Guard and remove a tag, relationship, component, or pair. */
  async remove(
    kind: Tag | Relationship | Component,
    target?: Entity,
  ): Promise<void> {
    return this.#tx.mutate(() =>
      removeEntityMember(this.#tx, this, kind, target),
    );
  }

  /** Validate, guard, and copy a component or pair value. */
  async set<T>(component: Component<T>, value: T): Promise<void>;
  async set<T>(
    component: Component<T>,
    target: Entity,
    value: T,
  ): Promise<void>;
  async set<T>(
    component: Component<T>,
    valueOrTarget: T | Entity,
    pairValue?: T,
  ): Promise<void> {
    const hasTarget = arguments.length === 3;
    const target = hasTarget ? (valueOrTarget as Entity) : undefined;
    const value = hasTarget ? pairValue : (valueOrTarget as T);
    return this.#tx.run(() =>
      setEntityComponent(this.#tx, this, component, value, target),
    );
  }

  /** Obtain a transaction-scoped accessor, constructing a default if absent. */
  async ensure<T>(
    component: Component<T>,
    target?: Entity,
  ): Promise<MutableComponent<T>> {
    return this.#tx.run(() =>
      ensureEntityComponent(this.#tx, this, component, target),
    );
  }

  /** Publish one OnSet notification with the current mutable component value. */
  async modified<T>(component: Component<T>, target?: Entity): Promise<void> {
    return this.#tx.mutate(async () => {
      await componentSlot(this.#tx, this, component, target);
      await commitMutation(this.#tx, {
        type: "modified",
        entity: this.id,
        component,
        ...(target ? { target: target.id } : {}),
      });
    });
  }

  /** Read and validate a detached component or pair value. */
  async get<T>(
    component: Component<T>,
    target?: Entity | typeof Wildcard,
  ): Promise<T | undefined> {
    return this.#tx.run(() =>
      readEntityComponent(this.#tx, this, component, target),
    );
  }

  /** Check a tag, component, or relationship (including inherited IsA values). */
  async has(
    kind: Tag | Relationship | Component,
    target?: Entity | typeof Wildcard,
  ): Promise<boolean> {
    return hasEntity(this.#tx, this, kind, target);
  }

  /** Enumerate direct type IDs in registry definition order. */
  async type(): Promise<readonly EntityTypeEntry[]> {
    return this.#tx.run(async () => {
      await this.#tx.existsReadable(this);
      return enumerateEntityType(this.#tx, this.id);
    });
  }

  /** Check membership owned by this entity rather than an inherited source. */
  async owns(
    kind: Tag | Relationship | Component,
    target?: Entity | typeof Wildcard,
  ): Promise<boolean> {
    return this.#tx.run(() => hasEntityDirect(this.#tx, this, kind, target));
  }

  /** Enumerate each concrete pair with its bound target and detached value. */
  async pairs<T>(
    component: Component<T>,
  ): Promise<{ target: Entity; value: T }[]> {
    return this.#tx.run(() => readEntityPairs(this.#tx, this, component));
  }

  /** Resolve the zero-based relationship target in storage order. */
  async target(
    relationship: Relationship,
    index = 0,
  ): Promise<Entity | undefined> {
    return this.#tx.run(async () => {
      if (!Number.isSafeInteger(index) || index < 0) {
        throw new ValidationError("invalid target index");
      }

      await this.#tx.exists(this);
      this.#tx.assertDefinition(relationship, "relationship");
      const id = (await readableEntityTargets(this.#tx, this, relationship))[
        index
      ];
      return id === undefined
        ? undefined
        : this.#tx.handle(entityIdSchema.parse(id));
    });
  }

  /** Visit the immediate ChildOf entities with transaction-owned handles. */
  async children(visit: (child: Entity) => unknown): Promise<void> {
    return this.#tx.run(() => visitEntityChildren(this.#tx, this, visit));
  }

  /** Resolve relationship targets as transaction-owned handles. */
  async targets(relationship: Relationship): Promise<Entity[]> {
    return this.#tx.run(async () => {
      await this.#tx.exists(this);
      this.#tx.assertDefinition(relationship, "relationship");
      return (await readableEntityTargets(this.#tx, this, relationship)).map(
        (id) => this.#tx.handle(entityIdSchema.parse(id)),
      );
    });
  }
}
