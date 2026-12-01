import type { EntityId, VerifiedTenantContext } from "../contracts/context";
import type { Tag, Relationship, Component } from "./definition";
import { InvariantError } from "./errors";
import type { GuardTransaction } from "./read-transaction";
import type { EcsEvent } from "./observer";

/** Identity of a durable event staged by `enqueue`. */
export type EventId = EntityId;

export type Mutation =
  | { type: "create"; entity: EntityId }
  | {
      type: "enqueue";
      event: Readonly<{ id: EventId; name: string; payload: unknown }>;
    }
  | { type: "publishView"; view: string; value: unknown }
  | { type: "invalidateVisibility" }
  | { type: "destruct"; entity: EntityId }
  | { type: "archive"; entity: EntityId }
  | { type: "restore"; entity: EntityId }
  | { type: "rename"; entity: EntityId; name: string | null }
  | { type: "emit"; entity: EntityId; event: EcsEvent; payload?: unknown }
  | { type: "addTag" | "removeTag"; entity: EntityId; tag: Tag }
  | {
      type: "setComponent";
      entity: EntityId;
      component: Component;
      value: unknown;
      target?: EntityId;
    }
  | { type: "removeComponent"; entity: EntityId; component: Component }
  | {
      type: "removePair";
      entity: EntityId;
      component: Component;
      target: EntityId;
    }
  | {
      type: "addEdge" | "removeEdge";
      entity: EntityId;
      relationship: Relationship;
      target: EntityId;
    };
export type Guard = (
  context: VerifiedTenantContext,
  mutation: Readonly<Mutation>,
  tx: GuardTransaction,
) => void | Promise<void>;

/**
 * A write handed to the mutation core (ecs-core.md D2). Guards never see these records:
 * `guardMutationOf` maps each to the `Mutation` the guards match on, so `initializeComponent` and
 * `setPair` reach a guard as a `setComponent` (a pair with `target`) and `setName` as a `rename`.
 */
export type CoreMutation =
  | {
      /** A new entity with a client-allocated id; the parent rides on the create (no separate edge op). */
      type: "create";
      entity: EntityId;
      name: string | null;
      parent: EntityId | null;
    }
  | { type: "setName"; entity: EntityId; name: string | null }
  | { type: "archive" | "restore"; entity: EntityId }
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
  | { type: "addTag" | "removeTag"; entity: EntityId; tag: Tag }
  | {
      type: "setComponent";
      entity: EntityId;
      component: Component;
      value: unknown;
      /** Silent write (`Entity.ensure().set`): no OnAdd/OnSet; caller announces via `modified()`. */
      silent?: true;
    }
  | {
      /** Insert-if-absent; omit `value` to use the component's schema default. */
      type: "initializeComponent";
      entity: EntityId;
      component: Component;
      value?: unknown;
    }
  | { type: "removeComponent"; entity: EntityId; component: Component }
  | {
      /**
       * Delete the entity and its subtree where the op sits in the order (D6). With `children` the
       * entity stays and each of its children is deleted with its subtree, guards first.
       */
      type: "destruct";
      entity: EntityId;
      children?: true;
    }
  | { type: "publishView"; view: string; value: unknown }
  | {
      type: "enqueue";
      event: Readonly<{ id: EventId; name: string; payload: unknown }>;
    }
  | { type: "invalidateVisibility" }
  | { type: "emit"; entity: EntityId; event: EcsEvent; payload?: unknown }
  | {
      type: "setPair";
      entity: EntityId;
      component: Component;
      target: EntityId;
      value: unknown;
      /** Silent write (`Entity.ensure().set`): no OnAdd/OnSet; caller announces via `modified()`. */
      silent?: true;
    }
  | {
      /** Insert-if-absent pair; omit `value` to use the component's schema default. */
      type: "initializePair";
      entity: EntityId;
      component: Component;
      target: EntityId;
      value?: unknown;
    }
  | {
      type: "removePair";
      entity: EntityId;
      component: Component;
      target: EntityId;
    }
  | {
      /** Announce `OnSet` for an existing mutable component or pair (`Entity.modified`). */
      type: "modified";
      entity: EntityId;
      component: Component;
      target?: EntityId;
    };

function guardComponentMutation(
  mutation: Extract<
    CoreMutation,
    | { type: "setComponent" }
    | { type: "initializeComponent" }
    | { type: "removeComponent" }
    | { type: "setPair" }
    | { type: "initializePair" }
    | { type: "removePair" }
  >,
): Mutation {
  switch (mutation.type) {
    case "setComponent":
    case "initializeComponent":
      return {
        type: "setComponent",
        entity: mutation.entity,
        component: mutation.component,
        value: structuredClone(mutation.value),
      };
    case "removeComponent":
      return {
        type: "removeComponent",
        entity: mutation.entity,
        component: mutation.component,
      };
    case "setPair":
    case "initializePair":
      return {
        type: "setComponent",
        entity: mutation.entity,
        component: mutation.component,
        value: structuredClone(mutation.value),
        target: mutation.target,
      };
    case "removePair":
      return {
        type: "removePair",
        entity: mutation.entity,
        component: mutation.component,
        target: mutation.target,
      };
  }
}

/**
 * The guard-facing form of a core mutation.
 * @param mutation - The write the core is about to apply; an initialize carries its resolved value.
 * @returns The `Mutation` every guard is shown for it.
 */
export function guardMutationOf(mutation: CoreMutation): Mutation {
  switch (mutation.type) {
    case "create":
      return { type: "create", entity: mutation.entity };
    case "setName":
      return {
        type: "rename",
        entity: mutation.entity,
        name: mutation.name,
      };
    case "archive":
    case "restore":
      return { type: mutation.type, entity: mutation.entity };
    case "addEdge":
    case "removeEdge":
      return {
        type: mutation.type,
        entity: mutation.entity,
        relationship: mutation.relationship,
        target: mutation.target,
      };
    case "addTag":
    case "removeTag":
      return {
        type: mutation.type,
        entity: mutation.entity,
        tag: mutation.tag,
      };
    case "setComponent":
    case "initializeComponent":
    case "removeComponent":
    case "setPair":
    case "initializePair":
    case "removePair":
      return guardComponentMutation(mutation);
    case "modified":
      throw new InvariantError("modified announcements are not guarded");
    case "destruct":
      return { type: "destruct", entity: mutation.entity };
    case "publishView":
      return {
        type: "publishView",
        view: mutation.view,
        value: structuredClone(mutation.value),
      };
    case "enqueue":
      return { type: "enqueue", event: structuredClone(mutation.event) };
    case "invalidateVisibility":
      return { type: "invalidateVisibility" };
    case "emit":
      return {
        type: "emit",
        entity: mutation.entity,
        event: mutation.event,
        payload: structuredClone(mutation.payload),
      };
  }
}
