import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { CoreContext } from "./core-context";
import { InvariantError } from "./errors";
import type { EventId, Mutation } from "./mutation";
import { guardMutationOf } from "./mutation";
import type { CoreMutation } from "./mutation";
import type { Transaction } from "./transaction";
import {
  internalEffectsOf,
  internalStateOf,
  internalStorageOf,
} from "./transaction-internals";

const viewNameSchema = z.string().min(1).max(255);

/**
 * Validate a view update before it is staged or written.
 * @param view - View name.
 * @param value - JSON payload.
 * @returns The mutation the core processes, with a detached payload.
 */
export function publishViewOf(
  view: string,
  value: unknown,
): Extract<CoreMutation, { type: "publishView" }> {
  return {
    type: "publishView",
    view: viewNameSchema.parse(view),
    value: structuredClone(z.json().parse(value)),
  };
}

/**
 * Validate a durable event before it is staged or written.
 * @param event - Event name and JSON payload.
 * @returns The mutation the core processes, with a generated id and a detached payload.
 */
export function enqueueOf(
  event: Readonly<{ name: string; payload: unknown }>,
): Extract<CoreMutation, { type: "enqueue" }> {
  const name = viewNameSchema.parse(event.name);
  const payload = z.json().parse(event.payload);
  return {
    type: "enqueue",
    event: Object.freeze({
      id: randomUUID() as EventId,
      name,
      payload: structuredClone(payload),
    }),
  };
}

/**
 * Bump the tenant's visibility revision directly (a guard that asked for it must not re-enter
 * the guards), which settles the attempt's open visibility requirement.
 * @param tx - The command transaction.
 */
export async function bumpVisibility(tx: Transaction): Promise<void> {
  const journal = internalStorageOf(tx).capabilities.streamJournal;

  if (!journal) {
    throw new InvariantError("visibility revision unavailable");
  }

  await journal.bumpStreamVisibility();
  internalStateOf(tx).invalidateAccess();
  internalEffectsOf(tx).invalidated();
}

/**
 * The effects of the mutation core (ecs-core.md D2, step 4c): publish a view, stage a durable
 * event, invalidate visibility, and emit a custom event. Each is ordered with the mutations
 * around it and goes through the guards like them. A publish or an invalidation settles the
 * requirement a guard may have raised on the attempt's `CommandEffects`; the collector checks
 * the open ones when the attempt finishes.
 */
export class EffectOps {
  readonly #ctx: CoreContext;

  constructor(ctx: CoreContext) {
    this.#ctx = ctx;
  }

  async #guard(mutation: CoreMutation): Promise<Mutation> {
    const shown = guardMutationOf(mutation);
    await this.#ctx.guard(shown);
    return shown;
  }

  /** Publish a validated view update in this transaction. */
  async publishView(
    mutation: Extract<CoreMutation, { type: "publishView" }>,
  ): Promise<void> {
    const { tx } = this.#ctx;
    const journal = internalStorageOf(tx).capabilities.streamJournal;

    if (!journal) {
      throw new InvariantError("stream journal unavailable");
    }

    await this.#guard(mutation);
    await this.#ctx.writePending();
    await journal.publishView(mutation.view, structuredClone(mutation.value));
    internalEffectsOf(tx).published(mutation.view);
  }

  /** Write a validated durable event in this transaction. */
  async enqueue(
    mutation: Extract<CoreMutation, { type: "enqueue" }>,
  ): Promise<void> {
    const { tx } = this.#ctx;
    const events = internalStorageOf(tx).capabilities.durableEvents;

    if (!events) {
      throw new InvariantError("durable event storage unavailable");
    }

    await this.#guard(mutation);
    await this.#ctx.writePending();
    await events.enqueue(mutation.event);
  }

  /** Bump the visibility revision after the guards agreed. */
  async invalidateVisibility(): Promise<void> {
    await this.#guard({ type: "invalidateVisibility" });
    await this.#ctx.writePending();
    await bumpVisibility(this.#ctx.tx);
  }

  /** Queue a custom event for the observers, after the guards agreed. */
  async emit(mutation: Extract<CoreMutation, { type: "emit" }>): Promise<void> {
    this.#ctx.assertLive(mutation.entity);
    await this.#guard(mutation);
    this.#ctx.emit(
      mutation.event,
      undefined,
      mutation.entity,
      structuredClone(mutation.payload),
    );
  }
}
