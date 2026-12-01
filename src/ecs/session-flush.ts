import type { EntityId } from "../contracts/context";
import type { CoreObservers } from "./core-context";
import type { Component, Relationship, Tag } from "./definition";
import { runAsSlice } from "./guard-ownership";
import { MutationCore } from "./mutation-core";
import type { CoreMutation } from "./mutation";
import type { EcsEvent } from "./observer";
import type { Transaction } from "./transaction";
import { internalReadsOf } from "./transaction-internals";

/** One write a `Session` staged, in staged order. */
export type StagedOp =
  | {
      type: "create";
      entity: EntityId;
      name: string | null;
      parentId: EntityId | null;
    }
  | { type: "setName"; entity: EntityId; name: string | null }
  | { type: "addTag"; entity: EntityId; tag: Tag }
  | { type: "removeTag"; entity: EntityId; tag: Tag }
  | {
      type: "setComponent";
      entity: EntityId;
      component: Component;
      value: unknown;
      /** `add(component)`: insert-if-absent with the schema default, not an upsert (D6). */
      initialize?: true;
    }
  | { type: "removeComponent"; entity: EntityId; component: Component }
  | {
      type: "addEdge";
      entity: EntityId;
      relationship: Relationship;
      target: EntityId;
    }
  | {
      type: "removeEdge";
      entity: EntityId;
      relationship: Relationship;
      target: EntityId;
    }
  | {
      type: "setPair";
      entity: EntityId;
      component: Component;
      target: EntityId;
      value: unknown;
    }
  | {
      type: "removePair";
      entity: EntityId;
      component: Component;
      target: EntityId;
    }
  | { type: "emit"; entity: EntityId; event: EcsEvent; payload: unknown }
  | { type: "archive"; entity: EntityId }
  | { type: "restore"; entity: EntityId }
  | { type: "destruct"; entity: EntityId }
  | Extract<
      CoreMutation,
      { type: "publishView" | "enqueue" | "invalidateVisibility" }
    >;

/**
 * A staged op and the slice it is attributed to: the one it was staged under (ecs-core.md D12), whichever slice's command
 * flushes it. `undefined` is a command issued outside any slice.
 */
export type AttributedOp = Readonly<{
  op: StagedOp;
  slice: string | undefined;
}>;

/** The core's form of a staged op. */
function mutationOf(op: StagedOp): CoreMutation {
  switch (op.type) {
    case "create":
      return {
        type: "create",
        entity: op.entity,
        name: op.name,
        parent: op.parentId,
      };
    case "setComponent":
      return op.initialize
        ? {
            type: "initializeComponent",
            entity: op.entity,
            component: op.component,
            value: op.value,
          }
        : op;
    default:
      return op;
  }
}

/**
 * Apply one batch of staged `Session` ops (ecs-core.md D2/D3b): the mutation core processes them
 * in staged order, running the guard before each op is applied to the attempt's `TxStateStore`.
 * An op that raised an observer event is a flush point: the batch so far is written, its history
 * recorded and the event delivered, and whatever an observer stages is processed right after,
 * before the next staged op. A destruct is applied where it was staged.
 * @param tx - Command transaction the session writes through.
 * @param ops - The staged ops, in staged order, each with the slice it was staged under: its guard runs as that slice.
 * @param observers - What the core needs of the Session: which events it wants, how to deliver
 *   them, and who a destruct removed.
 * @returns Every entity the destructs removed.
 */
export async function flushStagedOps(
  tx: Transaction,
  ops: readonly AttributedOp[],
  observers?: CoreObservers,
): Promise<ReadonlySet<EntityId>> {
  const core = new MutationCore(tx, { observers, foldEdges: true });
  // A guard that reads storage mid-flush must see the ops processed before it (D3 prefix flush).
  const stop = internalReadsOf(tx).onBeforeRead(() => core.writePending());

  try {
    return await tx.run(async () => {
      for (const { op, slice } of ops) {
        await runAsSlice(slice, () => core.apply(mutationOf(op)));

        if (core.hasEvents) {
          await core.flush();
        }
      }

      await core.flush();
      return core.destructed;
    });
  } finally {
    stop();
  }
}
