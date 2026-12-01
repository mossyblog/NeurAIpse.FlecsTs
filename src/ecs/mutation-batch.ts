import type { EntityId } from "../contracts/context";
import { CoreContext, initGate, tagGate } from "./core-context";
import type { Component } from "./definition";
import { ValidationError } from "./errors";
import { byEntityThenName, byPair } from "./shared";
import type { TxStateStore } from "./state-store";
import type { StorageFlushBatch } from "./storage";
import { assertValue } from "./value";

export type TagWrite = {
  entity: EntityId;
  name: string;
  before: boolean;
  after: boolean;
};

/*
 * A component key's writes since the last batch. `hadValue` is what the applied view held at first
 * touch (`undefined`: not read). `initFirst` is set when the key was absent and the first write was
 * an initialize, which the batch sends as insert-if-absent so storage can report a lost race.
 */
export type ComponentWrite = {
  entity: EntityId;
  name: string;
  hadValue: boolean | undefined;
  initFirst: { value: unknown } | undefined;
  last:
    | { kind: "set" | "init"; value: unknown }
    | { kind: "remove" }
    | undefined;
};

/** One pair written since the last batch settle (`hadValue`: storage state at first touch). */
export type PairBatchWrite = {
  source: EntityId;
  component: string;
  target: EntityId;
  hadValue: boolean;
  last: { kind: "set"; value: unknown } | { kind: "remove" };
};

/**
 * The component's schema default, validated and detached (the value `add(component)` stores).
 */
export function defaultValueOf(component: Component): unknown {
  const initial = component.schema.safeParse(undefined);

  if (!initial.success) {
    throw new ValidationError("component requires a default");
  }

  assertValue(initial.data, component.schema);
  return structuredClone(initial.data);
}

/**
 * Accumulates per-key net tag, component and pair writes since the last batch settle and compiles
 * them into sorted, deterministic `StorageFlushBatch` fields.
 */
export class MutationBatchBuffer {
  readonly #tags = new Map<string, TagWrite>();
  readonly #components = new Map<string, ComponentWrite>();
  readonly #pairWrites = new Map<string, PairBatchWrite>();

  /** Clear all buffered net writes after storage settles the batch. */
  clear(): void {
    this.#tags.clear();
    this.#components.clear();
    this.#pairWrites.clear();
  }

  /** Record a tag transition against the key's first-touch value. */
  recordTag(
    entity: EntityId,
    name: string,
    current: boolean,
    after: boolean,
  ): void {
    const key = `${entity}\0${name}`;
    this.#tags.set(key, {
      entity,
      name,
      before: this.#tags.get(key)?.before ?? current,
      after,
    });
  }

  /** Retrieve or create the component write record, preserving first-touch `hadValue`. */
  touchComponent(
    entity: EntityId,
    name: string,
    hadValue: boolean | undefined,
  ): ComponentWrite {
    const key = `${entity}\0${name}`;
    let write = this.#components.get(key);

    if (!write) {
      write = { entity, name, hadValue, initFirst: undefined, last: undefined };
      this.#components.set(key, write);
    }

    return write;
  }

  /** Record a pair write against the pair's first-touch presence. */
  touchPair(
    source: EntityId,
    component: string,
    target: EntityId,
    hadValue: boolean,
    last: PairBatchWrite["last"],
  ): void {
    const key = `${source}\0${component}\0${target}`;
    const existing = this.#pairWrites.get(key);
    this.#pairWrites.set(key, {
      source,
      component,
      target,
      hadValue: existing?.hadValue ?? hadValue,
      last,
    });
  }

  /** Build the combined `StorageFlushBatch` and register asked-for insert gates on `ctx`. */
  build(
    ctx: CoreContext,
    store: TxStateStore,
    opsBatch: StorageFlushBatch,
  ): StorageFlushBatch {
    const { addTags, removeTags } = this.#collectTags(ctx);
    const { sets, inits, removes } = this.#collectComponents(ctx, store);
    const { setPairs, removePairs } = this.#collectPairs();
    return {
      ...opsBatch,
      ...(addTags.length ? { addTags } : {}),
      ...(removeTags.length ? { removeTags } : {}),
      ...(sets.length ? { setComponents: sets } : {}),
      ...(inits.length ? { initializeComponents: inits } : {}),
      ...(removes.length ? { removeComponents: removes } : {}),
      ...(setPairs.length ? { setPairs } : {}),
      ...(removePairs.length ? { removePairs } : {}),
    };
  }

  #collectTags(ctx: CoreContext) {
    const changed = [...this.#tags.values()].filter(
      (write) => write.before !== write.after,
    );
    const addTags = changed
      .filter((tag) => tag.after)
      .map(({ entity, name }) => ({ entityId: entity, name }))
      .sort(byEntityThenName);
    const removeTags = changed
      .filter((tag) => !tag.after)
      .map(({ entity, name }) => ({ entityId: entity, name }))
      .sort(byEntityThenName);

    for (const { entityId, name } of addTags) {
      ctx.asked.set(tagGate(entityId, name), undefined);
    }

    return { addTags, removeTags };
  }

  #collectComponents(ctx: CoreContext, store: TxStateStore) {
    const sets: { entityId: EntityId; name: string; value: unknown }[] = [];
    const inits: { entityId: EntityId; name: string; value: unknown }[] = [];
    const removes: { entityId: EntityId; name: string }[] = [];

    for (const write of this.#components.values()) {
      const { entity: entityId, name, hadValue, initFirst, last } = write;

      if (last?.kind === "remove") {
        if (hadValue !== false) {
          removes.push({ entityId, name });
        }
      } else if (last?.kind === "set") {
        sets.push({ entityId, name, value: last.value });

        if (initFirst) {
          inits.push({ entityId, name, value: initFirst.value });
        }
      } else if (last?.kind === "init") {
        (initFirst ? inits : sets).push({ entityId, name, value: last.value });
      }
    }

    for (const { entityId, name } of inits) {
      ctx.asked.set(initGate(entityId, name), () =>
        store.forgetComponent(entityId, name),
      );
    }

    sets.sort(byEntityThenName);
    inits.sort(byEntityThenName);
    removes.sort(byEntityThenName);
    return { sets, inits, removes };
  }

  #collectPairs() {
    const setPairs: {
      source: EntityId;
      component: string;
      target: EntityId;
      value: unknown;
    }[] = [];
    const removePairs: {
      source: EntityId;
      component: string;
      target: EntityId;
    }[] = [];

    for (const write of this.#pairWrites.values()) {
      if (write.last.kind === "set") {
        setPairs.push({
          source: write.source,
          component: write.component,
          target: write.target,
          value: write.last.value,
        });
      } else if (write.hadValue) {
        removePairs.push({
          source: write.source,
          component: write.component,
          target: write.target,
        });
      }
    }

    setPairs.sort(byPair);
    removePairs.sort(byPair);
    return { setPairs, removePairs };
  }
}
