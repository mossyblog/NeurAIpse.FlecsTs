import type { Component, Relationship, Tag } from "./definition";
import type { Entity, MutableComponent } from "./entity";
import { parsePath } from "./entity-path";
import type { PathFormat } from "./entity-path";
import { EntityPathConflictError, ValidationError } from "./errors";
import { findInherited } from "./inheritance";
import { commitMutation, commitNamed } from "./mutation-core";
import { txGetComponent, txGetPair } from "./store-reads";
import type { Transaction } from "./transaction";
import { internalReadsOf } from "./transaction-internals";
import { assertValue } from "./value";

function componentCopy<T>(component: Component<T>, value: unknown): T {
  const parsed = component.schema.parse(value);
  assertValue(parsed, component.schema);
  return structuredClone(parsed);
}

function readComponentSlot<T>(component: Component<T>, value: unknown): T {
  if (value === undefined) {
    throw new ValidationError("mutable component is absent");
  }

  return componentCopy(component, value);
}

/** Validate `entity`, `component`, and optional `target`, returning a slot reader. */
export async function componentSlot<T>(
  tx: Transaction,
  entity: Entity,
  component: Component<T>,
  target?: Entity,
): Promise<() => Promise<unknown>> {
  tx.assertDefinition(component, "component");
  await tx.exists(entity);

  if (target) {
    await tx.exists(target);
  }

  return () =>
    target
      ? txGetPair(tx, entity.id, component.name, target.id)
      : txGetComponent(tx, entity.id, component.name);
}

async function addRelationship(
  tx: Transaction,
  entity: Entity,
  kind: Relationship,
  target: Entity,
): Promise<void> {
  tx.assertDefinition(kind, "relationship");
  await tx.exists(target);
  await commitMutation(tx, {
    type: "addEdge",
    entity: entity.id,
    relationship: kind,
    target: target.id,
  });
}

async function removeRelationship(
  tx: Transaction,
  entity: Entity,
  kind: Relationship,
  target: Entity,
): Promise<void> {
  tx.assertDefinition(kind, "relationship");
  await tx.exists(target);
  await commitMutation(tx, {
    type: "removeEdge",
    entity: entity.id,
    relationship: kind,
    target: target.id,
  });
}

/** Assign a path to `entity`, creating missing parent segments and moving/renaming as needed. */
export async function addEntityPath(
  tx: Transaction,
  entity: Entity,
  path: string,
  parent?: Entity,
  format?: PathFormat,
): Promise<void> {
  await tx.exists(entity);

  if (parent) {
    await tx.exists(parent);
  }

  const { absolute, parts } = parsePath(path, format);
  const reads = internalReadsOf(tx);
  const leaf = parts.pop();
  let scope = absolute ? undefined : parent;

  if (leaf === undefined) {
    throw new ValidationError("invalid entity path");
  }

  for (const segment of parts) {
    scope = tx.handle(await commitNamed(tx, segment, scope?.id));
  }

  const relation = tx.definitions.childOf;
  const [previous] = await tx.txTargets(entity.id, relation.name);
  const destination = scope?.id ?? (absolute ? undefined : previous);
  const existing = await reads.findNamedEntity(leaf, destination);

  if (existing === entity.id) {
    return;
  }

  if (existing) {
    throw new EntityPathConflictError();
  }

  const moving = destination !== previous;

  if (moving) {
    const name = await reads.getEntityName(entity.id);

    if (
      name !== undefined &&
      name !== leaf &&
      (await reads.findNamedEntity(name, destination))
    ) {
      throw new EntityPathConflictError();
    }
  }

  if (moving && scope) {
    await addRelationship(tx, entity, relation, scope);
  } else if (moving && previous) {
    await removeRelationship(tx, entity, relation, tx.handle(previous));
  }

  await commitMutation(tx, { type: "setName", entity: entity.id, name: leaf });
}

/** Add a tag, default component, or relationship edge to `entity`. */
export async function addEntityMember(
  tx: Transaction,
  entity: Entity,
  kind: Tag | Relationship | Component,
  target?: Entity,
): Promise<void> {
  await tx.exists(entity);

  if (target !== undefined) {
    await addRelationship(tx, entity, kind as Relationship, target);
  } else if (kind.kind === "component") {
    await commitMutation(tx, {
      type: "initializeComponent",
      entity: entity.id,
      component: kind,
    });
  } else {
    await commitMutation(tx, {
      type: "addTag",
      entity: entity.id,
      tag: kind as Tag,
    });
  }
}

/** Remove a tag, component, pair component, or relationship edge from `entity`. */
export async function removeEntityMember(
  tx: Transaction,
  entity: Entity,
  kind: Tag | Relationship | Component,
  target?: Entity,
): Promise<void> {
  await tx.exists(entity);

  if (target !== undefined) {
    if (kind.kind === "component") {
      tx.assertDefinition(kind, "component");
      await tx.exists(target);
      await commitMutation(tx, {
        type: "removePair",
        entity: entity.id,
        component: kind,
        target: target.id,
      });
    } else {
      await removeRelationship(tx, entity, kind as Relationship, target);
    }
  } else if (kind.kind === "tag") {
    await commitMutation(tx, {
      type: "removeTag",
      entity: entity.id,
      tag: kind,
    });
  } else {
    await commitMutation(tx, {
      type: "removeComponent",
      entity: entity.id,
      component: kind as Component,
    });
  }
}

/** Validate, copy, and stage a component or pair value on `entity`. */
export async function setEntityComponent<T>(
  tx: Transaction,
  entity: Entity,
  component: Component<T>,
  value: T | undefined,
  target?: Entity,
): Promise<void> {
  tx.assertDefinition(component, "component");
  const copy = componentCopy(component, value);
  await tx.mutate(async () => {
    await tx.exists(entity);

    if (target) {
      await tx.exists(target);
      await commitMutation(tx, {
        type: "setPair",
        entity: entity.id,
        component,
        target: target.id,
        value: copy,
      });
    } else {
      await commitMutation(tx, {
        type: "setComponent",
        entity: entity.id,
        component,
        value: copy,
      });
    }
  });
}

async function initializeEnsuredSlot<T>(
  tx: Transaction,
  entity: Entity,
  component: Component<T>,
  target?: Entity,
): Promise<void> {
  const read = await componentSlot(tx, entity, component, target);

  if ((await read()) !== undefined) {
    return;
  }

  const existing =
    !target && tx.definitions.isInheritable(component)
      ? await findInherited(entity.id, tx.isaGraph(), (id) =>
          txGetComponent(tx, id, component.name),
        )
      : undefined;
  const initial = component.schema.safeParse(existing);

  if (!initial.success) {
    throw new ValidationError("component requires a default");
  }

  assertValue(initial.data, component.schema);
  const value = structuredClone(initial.data);
  await commitMutation(
    tx,
    target
      ? {
          type: "initializePair",
          entity: entity.id,
          component,
          target: target.id,
          value,
        }
      : {
          type: "initializeComponent",
          entity: entity.id,
          component,
          value,
        },
  );
}

function buildMutableAccessor<T>(
  tx: Transaction,
  entity: Entity,
  component: Component<T>,
  target?: Entity,
): MutableComponent<T> {
  return Object.freeze({
    get: () =>
      tx.run(async () => {
        const read = await componentSlot(tx, entity, component, target);
        return readComponentSlot(component, await read());
      }),
    set: (value: T) =>
      tx.run(async () => {
        const copy = componentCopy(component, value);
        await tx.mutate(async () => {
          const read = await componentSlot(tx, entity, component, target);

          if ((await read()) === undefined) {
            throw new ValidationError("mutable component is absent");
          }

          await commitMutation(
            tx,
            target
              ? {
                  type: "setPair",
                  entity: entity.id,
                  component,
                  target: target.id,
                  value: copy,
                  silent: true,
                }
              : {
                  type: "setComponent",
                  entity: entity.id,
                  component,
                  value: copy,
                  silent: true,
                },
          );
        });
      }),
  });
}

/** Obtain a transaction-scoped mutable component accessor, constructing a default if absent. */
export async function ensureEntityComponent<T>(
  tx: Transaction,
  entity: Entity,
  component: Component<T>,
  target?: Entity,
): Promise<MutableComponent<T>> {
  tx.assertDefinition(component, "component");
  tx.valid(entity);

  if (target) {
    tx.valid(target);
  }

  // Initialization is idempotent, so it applies even inside a deferral scope.
  await tx.applyNow(() => initializeEnsuredSlot(tx, entity, component, target));
  return buildMutableAccessor(tx, entity, component, target);
}
