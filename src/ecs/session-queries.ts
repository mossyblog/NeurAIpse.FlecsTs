import { entityIdSchema } from "../contracts/context";
import type { EntityId } from "../contracts/context";
import type { Component, Relationship, Tag } from "./definition";
import { enumerateEntityType } from "./entity-type";
import type { EntityTypeEntry } from "./entity-type";
import { AccessError } from "./errors";
import type { SessionHydration } from "./session-hydration";
import { absent } from "./shared";
import type { StagedView } from "./staged-view";
import type { TxStateStore } from "./state-store";
import type { Transaction } from "./transaction";
import { internalReadsOf } from "./transaction-internals";
import { assertValue } from "./value";

/**
 * The reads of a `Session` that cannot be answered from hydrated state: they ask storage.
 * Every one first applies what the Session staged (`flushPending`), so a read sees the
 * Session's own writes (ecs-core.md D3), and every id it returns has passed the row filter
 * (D7): an entity the actor cannot read is left out as if it did not exist.
 */
export class SessionQueries {
  readonly #tx: Transaction;
  readonly #store: TxStateStore;
  readonly #view: StagedView;
  readonly #hydration: SessionHydration;
  readonly #flushPending: () => Promise<void>;

  constructor(
    tx: Transaction,
    store: TxStateStore,
    view: StagedView,
    hydration: SessionHydration,
    flushPending: () => Promise<void>,
  ) {
    this.#tx = tx;
    this.#store = store;
    this.#view = view;
    this.#hydration = hydration;
    this.#flushPending = flushPending;
  }

  async #requireAlive(id: EntityId): Promise<void> {
    if (!this.#view.isAlive(id) || !(await this.#hydration.mayRead(id))) {
      throw new AccessError("not_found", "entity not found");
    }
  }

  /**
   * Follow a relationship from a source that carries the tags, like `Transaction.matchTargets`.
   * @returns The readable targets in storage order; none when the source itself is hidden.
   */
  async matchTargets(
    id: EntityId,
    tag: Tag,
    relationship: Relationship,
    requiredTag?: Tag,
  ): Promise<EntityId[]> {
    await this.#flushPending();
    const source = entityIdSchema.parse(id);
    const matched = await this.#tx.matchTargets(
      source,
      tag,
      relationship,
      requiredTag,
    );

    const ids = matched.map((entity) => entity.id);
    // One decision per entity, the source included: the edges the match cached in the store
    // are only readable by a later `load` once each target has a verdict.
    const visible = new Set(await this.#hydration.readable([source, ...ids]));
    return visible.has(source) ? ids.filter((id) => visible.has(id)) : [];
  }

  /**
   * Every pair of a component, with both ends readable.
   * @returns The rows in storage order; a row with a hidden end is left out.
   */
  async queryPairs<T>(
    component: Component<T>,
  ): Promise<{ source: EntityId; target: EntityId; value: T }[]> {
    await this.#flushPending();
    const rows = await this.#tx.queryPairs(component);
    const visible = new Set(
      await this.#hydration.readable([
        ...new Set(rows.flatMap((row) => [row.source.id, row.target.id])),
      ]),
    );

    return rows
      .filter((row) => visible.has(row.source.id) && visible.has(row.target.id))
      .map((row) => ({
        source: row.source.id,
        target: row.target.id,
        value: row.value,
      }));
  }

  /** The immediate ChildOf children of an entity the actor can read. */
  async fetchChildren(id: EntityId): Promise<readonly EntityId[]> {
    await this.#flushPending();
    await this.#requireAlive(id);
    const ids = await this.#tx.run(() =>
      internalReadsOf(this.#tx).childIds(id),
    );
    return Object.freeze(
      await this.#hydration.readable(
        ids.map((child) => entityIdSchema.parse(child)),
      ),
    );
  }

  /** The direct type of an entity; a pair whose target is hidden is left out. */
  async fetchType(id: EntityId): Promise<readonly EntityTypeEntry[]> {
    await this.#flushPending();
    await this.#requireAlive(id);
    const entries = await this.#tx.run(() => enumerateEntityType(this.#tx, id));

    if (!this.#tx.hasRowFilter()) {
      return entries;
    }

    const targetOf = (entry: EntityTypeEntry): EntityId | undefined => {
      if (typeof entry !== "object" || entry.kind !== "pair") {
        return undefined;
      }

      const target = entry.target;
      return typeof target === "symbol"
        ? undefined
        : typeof target === "string"
          ? target
          : target.id;
    };

    const targets = entries.flatMap((entry) => targetOf(entry) ?? []);
    const visible = new Set(await this.#hydration.readable(targets));
    return Object.freeze(
      entries.filter((entry) => {
        const target = targetOf(entry);
        return target === undefined || visible.has(target);
      }),
    );
  }

  /** One pair value, read from storage after the staged writes; a hidden target has no pair. */
  async fetchPair<T>(
    id: EntityId,
    component: Component<T>,
    target: EntityId,
  ): Promise<T | undefined> {
    await this.#flushPending();
    this.#tx.assertDefinition(component, "component");
    await this.#requireAlive(id);

    if (this.#view.isDestructed(target)) {
      return undefined;
    }

    if (!(await this.#hydration.mayRead(target))) {
      return undefined;
    }

    const raw = await this.#tx.run(() =>
      internalReadsOf(this.#tx).getPair(id, component.name, target),
    );
    this.#store.setPair(id, component.name, target, raw ?? absent);
    return raw === undefined ? undefined : this.#parse(component, raw);
  }

  /** Every pair of a component an entity is the source of, with a readable target. */
  async fetchPairs<T>(
    id: EntityId,
    component: Component<T>,
  ): Promise<{ target: EntityId; value: T }[]> {
    await this.#flushPending();
    this.#tx.assertDefinition(component, "component");
    await this.#requireAlive(id);
    const reads = internalReadsOf(this.#tx);
    const targets = await this.#hydration.readable(
      (await this.#tx.run(() => reads.pairTargets(id, component.name))).map(
        (target) => entityIdSchema.parse(target),
      ),
    );
    const found = new Map<EntityId, unknown>();

    for (const target of targets) {
      const raw = await this.#tx.run(() =>
        reads.getPair(id, component.name, target),
      );

      if (raw !== undefined) {
        found.set(target, raw);
      }
    }

    this.#store.setPairs(id, component.name, found);
    return [...found].map(([target, raw]) => ({
      target,
      value: this.#parse(component, raw),
    }));
  }

  #parse<T>(component: Component<T>, raw: unknown): T {
    const parsed = component.schema.parse(raw);
    assertValue(parsed, component.schema);
    return structuredClone(parsed);
  }
}
