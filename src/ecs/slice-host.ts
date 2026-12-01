import { createFront } from "./front";
import type { Registry } from "./registry";
import type { createPolicyEcs } from "./runtime";
import { createSessionObservers } from "./session-observer";
import { createSessionSchedule } from "./session-schedule";
import type { SliceHost } from "./slice";

/**
 * Build what a sealed engine hands every slice's `setup`: the Session front-end, whose command
 * Sessions deliver the observers slices declare, and the one schedule and observer registry behind
 * `SliceContext.system`, `pipeline` and `observer`.
 * @param registry - The engine's registry, which the schedule's and observers' terms resolve against.
 * @param ecs - The sealed policy ECS owning authorization, receipts and the guards.
 * @returns The host for `composeSlices(...).setup`.
 */
export function createSliceHost(
  registry: Registry,
  ecs: ReturnType<typeof createPolicyEcs>,
): SliceHost {
  const observers = createSessionObservers(registry);
  return Object.freeze({
    front: createFront(ecs, { observers: observers.dispatch }),
    schedule: createSessionSchedule(registry),
    observers,
  });
}
