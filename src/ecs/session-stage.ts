import { randomUUID } from "node:crypto";
import type { EntityId } from "../contracts/context";
import { childOfName } from "./definition";
import type { Component, Relationship, Tag } from "./definition";
import { AccessError, ValidationError } from "./errors";
import { enqueueOf, publishViewOf } from "./effect-ops";
import { attributedSlice } from "./guard-ownership";
import { defaultValueOf } from "./mutation-core";
import { OnAdd, OnRemove, OnSet, validateEvent } from "./observer";
import type { EcsEvent } from "./observer";
import { endpointToId } from "./session-entity";
import type { SessionEndpoint } from "./session-entity";
import type { AttributedOp, StagedOp } from "./session-flush";
import { absent, validEntityName } from "./shared";
import type { StagedView } from "./staged-view";
import type { Transaction } from "./transaction";
import { assertValue } from "./value";

export type SessionCreateOptions = Readonly<{
  name?: string;
  parent?: SessionEndpoint;
}>;

/**
 * The write half of a `Session`: each call validates, lays the change over the `StagedView`
 * (so the Session reads its own writes at once) and appends one op to the log the flush
 * later guards, applies and writes. Nothing here touches storage.
 */
export class SessionStager {
  readonly #tx: Transaction;
  readonly #view: StagedView;
  readonly #assertWritable: () => void;
  readonly #ops: AttributedOp[] = [];

  constructor(tx: Transaction, view: StagedView, assertWritable: () => void) {
    this.#tx = tx;
    this.#view = view;
    this.#assertWritable = assertWritable;
  }

  /** How many staged ops wait for a flush. */
  get pending(): number {
    return this.#ops.length;
  }

  /** Take the staged ops, in staged order, for a flush. */
  drain(): AttributedOp[] {
    return this.#ops.splice(0);
  }

  /** Append one op, with the slice the write is attributed to as of now (ecs-core.md D12): the flush guards it as that slice. */
  #push(op: StagedOp): void {
    this.#ops.push({ op, slice: attributedSlice() });
  }

  #requireAlive(id: EntityId): void {
    if (!this.#view.isAlive(id)) {
      throw new AccessError("not_found", "entity not found");
    }
  }

  /** Stage a new entity and return its client-allocated id. */
  create(options?: SessionCreateOptions): EntityId {
    this.#assertWritable();
    const id = randomUUID() as EntityId;
    let name: string | null = null;

    if (options?.name !== undefined) {
      if (!validEntityName(options.name)) {
        throw new ValidationError("invalid entity name");
      }

      name = options.name;
    }

    const parentId =
      options?.parent !== undefined ? endpointToId(options.parent) : null;

    if (parentId !== null && this.#view.isDestructed(parentId)) {
      throw new AccessError("not_found", "parent entity has been destructed");
    }

    this.#view.create(id, name, parentId);
    this.#push({ type: "create", entity: id, name, parentId });
    return id;
  }

  add(
    id: EntityId,
    kind: Tag | Component | Relationship,
    target?: SessionEndpoint,
  ): void {
    this.#assertWritable();
    this.#requireAlive(id);

    if (kind.kind === "relationship") {
      this.#tx.assertDefinition(kind, "relationship");

      if (target === undefined) {
        throw new ValidationError("relationship add requires a target");
      }

      this.#stageAddEdge(id, kind, endpointToId(target));
      return;
    }

    if (target !== undefined) {
      throw new ValidationError(`${kind.kind} add does not take a target`);
    }

    if (kind.kind === "component") {
      this.#tx.assertDefinition(kind, "component");
      const current = this.#view.component(id, kind.name);

      if (current !== undefined && current !== absent) {
        return;
      }

      const copy = defaultValueOf(kind);
      this.#view.setComponent(id, kind.name, copy);
      this.#push({
        type: "setComponent",
        entity: id,
        component: kind,
        value: structuredClone(copy),
        initialize: true,
      });
      return;
    }

    this.#tx.assertDefinition(kind, "tag");

    if (this.#view.tag(id, kind.name) === true) {
      return;
    }

    this.#view.setTag(id, kind.name, true);
    this.#push({ type: "addTag", entity: id, tag: kind });
  }

  #stageAddEdge(
    id: EntityId,
    relationship: Relationship,
    targetId: EntityId,
  ): void {
    if (this.#view.isDestructed(targetId)) {
      throw new AccessError("not_found", "target entity has been destructed");
    }

    const current = this.#view.edges(id, relationship.name);

    if (relationship.name === childOfName) {
      if (targetId === id) {
        throw new ValidationError("invalid ChildOf parent");
      }

      if (current?.[0] === targetId) {
        return;
      }

      // The flush replaces the old parent itself, whether or not this handle knows it.
      this.#view.setEdges(id, relationship.name, [targetId]);
    } else if (current?.includes(targetId)) {
      return;
    } else if (current) {
      this.#view.setEdges(id, relationship.name, [...current, targetId]);
    }

    this.#push({
      type: "addEdge",
      entity: id,
      relationship,
      target: targetId,
    });
  }

  set<T>(
    id: EntityId,
    component: Component<T>,
    value: T,
    target?: SessionEndpoint,
  ): void {
    this.#assertWritable();
    this.#requireAlive(id);
    this.#tx.assertDefinition(component, "component");
    const parsed = component.schema.parse(value);
    assertValue(parsed, component.schema);
    const copy = structuredClone(parsed);

    if (target !== undefined) {
      this.#stagePair(id, component, endpointToId(target), copy);
      return;
    }

    this.#view.setComponent(id, component.name, copy);
    this.#push({
      type: "setComponent",
      entity: id,
      component,
      value: structuredClone(copy),
    });
  }

  #stagePair(
    id: EntityId,
    component: Component,
    targetId: EntityId,
    value: unknown,
  ): void {
    if (this.#view.isDestructed(targetId)) {
      throw new AccessError("not_found", "target entity has been destructed");
    }

    this.#view.setPair(id, component.name, targetId, value);
    this.#push({
      type: "setPair",
      entity: id,
      component,
      target: targetId,
      value: structuredClone(value),
    });
  }

  #stageRemovePair(
    id: EntityId,
    component: Component,
    targetId: EntityId,
  ): void {
    this.#tx.assertDefinition(component, "component");
    const known = this.#view.pair(id, component.name, targetId);

    if (known === absent) {
      return;
    }

    this.#view.setPair(id, component.name, targetId, absent);
    this.#push({
      type: "removePair",
      entity: id,
      component,
      target: targetId,
    });
  }

  emit(id: EntityId, event: EcsEvent, payload: unknown): void {
    this.#assertWritable();
    this.#requireAlive(id);
    validateEvent(event);

    if (event === OnAdd || event === OnSet || event === OnRemove) {
      throw new ValidationError("cannot emit a built-in mutation event");
    }

    this.#push({
      type: "emit",
      entity: id,
      event,
      payload: structuredClone(payload),
    });
  }

  remove(
    id: EntityId,
    kind: Tag | Component | Relationship,
    target?: SessionEndpoint,
  ): void {
    this.#assertWritable();
    this.#requireAlive(id);

    if (kind.kind === "component" && target !== undefined) {
      this.#stageRemovePair(id, kind, endpointToId(target));
      return;
    }

    if (kind.kind === "relationship") {
      this.#tx.assertDefinition(kind, "relationship");

      if (target === undefined) {
        throw new ValidationError("relationship remove requires a target");
      }

      this.#stageRemoveEdge(id, kind, endpointToId(target));
      return;
    }

    if (target !== undefined) {
      throw new ValidationError(`${kind.kind} remove does not take a target`);
    }

    if (kind.kind === "tag") {
      this.#tx.assertDefinition(kind, "tag");

      if (this.#view.tag(id, kind.name) === false) {
        return;
      }

      this.#view.setTag(id, kind.name, false);
      this.#push({ type: "removeTag", entity: id, tag: kind });
      return;
    }

    this.#tx.assertDefinition(kind, "component");

    if (this.#view.component(id, kind.name) === absent) {
      return;
    }

    this.#view.setComponent(id, kind.name, absent);
    this.#push({ type: "removeComponent", entity: id, component: kind });
  }

  #stageRemoveEdge(
    id: EntityId,
    relationship: Relationship,
    targetId: EntityId,
  ): void {
    const current = this.#view.edges(id, relationship.name);

    if (relationship.name === childOfName) {
      if (current !== undefined && current[0] !== targetId) {
        return;
      }

      this.#view.setEdges(id, relationship.name, []);
    } else if (current) {
      if (!current.includes(targetId)) {
        return;
      }

      this.#view.setEdges(
        id,
        relationship.name,
        current.filter((entry) => entry !== targetId),
      );
    }

    this.#push({
      type: "removeEdge",
      entity: id,
      relationship,
      target: targetId,
    });
  }

  setName(id: EntityId, name: string | null): void {
    this.#assertWritable();
    this.#requireAlive(id);

    if (name !== null && !validEntityName(name)) {
      throw new ValidationError("invalid entity name");
    }

    if (this.#view.name(id) === name) {
      return;
    }

    this.#view.setName(id, name);
    this.#push({ type: "setName", entity: id, name });
  }

  archive(id: EntityId): void {
    this.#assertWritable();
    this.#requireAlive(id);

    if (this.#view.archived(id) === true) {
      return;
    }

    this.#view.setArchived(id, true);
    this.#push({ type: "archive", entity: id });
  }

  restore(id: EntityId): void {
    this.#assertWritable();
    this.#requireAlive(id);

    if (this.#view.archived(id) === false) {
      return;
    }

    this.#view.setArchived(id, false);
    this.#push({ type: "restore", entity: id });
  }

  destruct(id: EntityId): void {
    this.#assertWritable();
    this.#requireAlive(id);
    this.#view.destruct(id);
    this.#push({ type: "destruct", entity: id });
  }

  /** Stage a validated view update, ordered with the writes around it. */
  publishView(view: string, value: unknown): void {
    this.#assertWritable();
    this.#push(publishViewOf(view, value));
  }

  /** Stage a validated durable event, ordered with the writes around it. */
  enqueue(event: Readonly<{ name: string; payload: unknown }>): string {
    this.#assertWritable();
    const staged = enqueueOf(event);
    this.#push(staged);
    return staged.event.id;
  }

  /** Stage a visibility invalidation, ordered with the writes around it. */
  invalidateVisibility(): void {
    this.#assertWritable();
    this.#push({ type: "invalidateVisibility" });
  }
}
