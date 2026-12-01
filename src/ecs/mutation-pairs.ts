import type { CoreContext } from "./core-context";
import { AccessError, ValidationError } from "./errors";
import type { FlushJournal } from "./flush-journal";
import { guardMutationOf } from "./mutation";
import type { CoreMutation } from "./mutation";
import { defaultValueOf } from "./mutation-batch";
import type { MutationBatchBuffer } from "./mutation-batch";
import { OnAdd, OnSet } from "./observer";
import { absent } from "./shared";
import type { TxStateStore } from "./state-store";
import type { Transaction } from "./transaction";
import { internalStorageOf } from "./transaction-internals";
import { assertValue } from "./value";

/** Process a `setPair` core mutation. */
export async function applySetPair(
  tx: Transaction,
  ctx: CoreContext,
  store: TxStateStore,
  journal: FlushJournal,
  batch: MutationBatchBuffer,
  mutation: Extract<CoreMutation, { type: "setPair" }>,
): Promise<void> {
  const { entity, component, target } = mutation;
  tx.assertDefinition(component, "component");

  if (!(await ctx.read(() => tx.txEntityExists(target)))) {
    throw new AccessError("not_found", "entity not found");
  }

  const before = await ctx.pairValue(entity, component.name, target);
  await ctx.guard(guardMutationOf(mutation));
  const value = structuredClone(mutation.value);
  store.setPair(entity, component.name, target, value);
  store.invalidateAccess();
  batch.touchPair(entity, component.name, target, before !== undefined, {
    kind: "set",
    value,
  });
  journal.history(entity, {
    op: "setPair",
    name: component.name,
    target,
    ...(before !== undefined ? { before: structuredClone(before) } : {}),
    after: structuredClone(value),
  });

  if (!mutation.silent) {
    const id = tx.pair(component, target);

    if (before === undefined) {
      ctx.emit(OnAdd, id, entity, structuredClone(value));
    }

    ctx.emit(OnSet, id, entity, structuredClone(value));
  }
}

/** Process an `initializePair` core mutation (insert-if-absent against storage). */
export async function applyInitializePair(
  tx: Transaction,
  ctx: CoreContext,
  store: TxStateStore,
  journal: FlushJournal,
  mutation: Extract<CoreMutation, { type: "initializePair" }>,
): Promise<void> {
  const { entity, component, target } = mutation;
  tx.assertDefinition(component, "component");

  if (!(await ctx.read(() => tx.txEntityExists(target)))) {
    throw new AccessError("not_found", "entity not found");
  }

  if ((await ctx.pairValue(entity, component.name, target)) !== undefined) {
    return;
  }

  const value =
    mutation.value === undefined
      ? defaultValueOf(component)
      : structuredClone(mutation.value);
  await ctx.guard(guardMutationOf({ ...mutation, value }));
  await ctx.writePending();
  const added = await internalStorageOf(tx).initializePair(
    entity,
    component.name,
    target,
    value,
  );

  if (added) {
    store.setPair(entity, component.name, target, value);
    store.invalidateAccess();
    journal.history(entity, {
      op: "setPair",
      name: component.name,
      target,
      after: structuredClone(value),
    });
    ctx.emit(OnAdd, tx.pair(component, target), entity, structuredClone(value));
  } else {
    store.forgetPair(entity, component.name, target);
  }
}

/** Process a `removePair` core mutation. */
export async function applyRemovePair(
  tx: Transaction,
  ctx: CoreContext,
  store: TxStateStore,
  journal: FlushJournal,
  batch: MutationBatchBuffer,
  mutation: Extract<CoreMutation, { type: "removePair" }>,
): Promise<void> {
  const { entity, component, target } = mutation;
  tx.assertDefinition(component, "component");
  let before = await ctx.pairValue(entity, component.name, target);

  if (before === undefined) {
    return;
  }

  await ctx.guard(guardMutationOf(mutation));
  const id = tx.pair(component, target);
  const notified = await ctx.removing(id, entity, before);

  if (notified) {
    ctx.assertLive(entity);
    before = await ctx.pairValue(entity, component.name, target);

    if (before === undefined) {
      return;
    }
  }

  tx.definitions.destructor(component)?.(structuredClone(before));
  store.setPair(entity, component.name, target, absent);
  store.invalidateAccess();
  batch.touchPair(entity, component.name, target, true, { kind: "remove" });
  journal.history(entity, {
    op: "removePair",
    name: component.name,
    target,
    before: structuredClone(before),
  });
}

/** Process a `modified` notification for a mutable component or pair. */
export async function applyModified(
  tx: Transaction,
  ctx: CoreContext,
  mutation: Extract<CoreMutation, { type: "modified" }>,
): Promise<void> {
  const { entity, component, target } = mutation;
  tx.assertDefinition(component, "component");

  if (
    target !== undefined &&
    !(await ctx.read(() => tx.txEntityExists(target)))
  ) {
    throw new AccessError("not_found", "entity not found");
  }

  const raw =
    target !== undefined
      ? await ctx.pairValue(entity, component.name, target)
      : await ctx.componentValue(entity, component.name);

  if (raw === undefined) {
    throw new ValidationError("mutable component is absent");
  }

  const parsed = component.schema.parse(raw);
  assertValue(parsed, component.schema);
  const id = target !== undefined ? tx.pair(component, target) : component;
  ctx.emit(OnSet, id, entity, structuredClone(parsed));
}
