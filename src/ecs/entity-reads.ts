import type { EntityId } from "../contracts/context";
import { entityIdSchema } from "../contracts/context";
import type { Component, Relationship, Tag } from "./definition";
import type { Entity } from "./entity";
import { assertPathFormat, escapeSegment } from "./entity-path";
import type { PathOptions } from "./entity-path";
import { ValidationError } from "./errors";
import { findInherited, hasInherited } from "./inheritance";
import { pair, Wildcard } from "./query";
import {
  txGetComponent,
  txGetPair,
  txHasEdge,
  txHasTag,
  txPairTargets,
} from "./store-reads";
import type { Transaction } from "./transaction";
import { internalReadsOf } from "./transaction-internals";
import { assertValue } from "./value";

/** Render a named path for `entity` relative to an ancestor or root prefix. */
export async function readEntityPath(
  tx: Transaction,
  entity: Entity,
  options: PathOptions = {},
): Promise<string | undefined> {
  await tx.existsReadable(entity);
  const { relativeTo, separator = "::", prefix = "" } = options;
  assertPathFormat(separator, prefix);

  if (relativeTo) {
    await tx.existsReadable(relativeTo);
  }

  const reads = internalReadsOf(tx);
  const segments: string[] = [];
  const visited = new Set<EntityId>();
  let current: EntityId | undefined = entity.id;

  while (current && current !== relativeTo?.id) {
    if (visited.has(current)) {
      throw new ValidationError("cyclic entity path");
    }

    if (current !== entity.id && !(await tx.mayReadSource(current))) {
      return undefined;
    }

    visited.add(current);
    const name = await reads.getEntityName(current);

    if (name === undefined) {
      return undefined;
    }

    segments.push(escapeSegment(name, separator));
    [current] = await tx.txTargets(current, tx.definitions.childOf.name);
  }

  return (current ? "" : prefix) + segments.reverse().join(separator);
}

/** Read, validate and detach a component or pair value (including IsA inheritance). */
export async function readEntityComponent<T>(
  tx: Transaction,
  entity: Entity,
  component: Component<T>,
  target?: Entity | typeof Wildcard,
): Promise<T | undefined> {
  await tx.exists(entity);
  tx.assertDefinition(component, "component");

  if (target !== undefined && target !== Wildcard) {
    await tx.exists(target);
  }

  if (!(await tx.mayReadSource(entity.id))) {
    return undefined;
  }

  let value: unknown;

  if (target === Wildcard) {
    const [first] = await tx.readableIds(
      await txPairTargets(tx, entity.id, component.name),
    );
    value =
      first === undefined
        ? undefined
        : await txGetPair(tx, entity.id, component.name, first);
  } else if (target !== undefined) {
    value = (await tx.mayReadSource(target.id))
      ? await txGetPair(tx, entity.id, component.name, target.id)
      : undefined;
  } else {
    value = await txGetComponent(tx, entity.id, component.name);
  }

  if (
    value === undefined &&
    !target &&
    tx.definitions.isInheritable(component)
  ) {
    value = await findInherited(entity.id, tx.isaGraph(), (id) =>
      txGetComponent(tx, id, component.name),
    );
  }

  if (value === undefined) {
    return undefined;
  }

  const parsed = component.schema.parse(value);
  assertValue(parsed, component.schema);
  return structuredClone(parsed);
}

/** Check direct (non-inherited) tag, component, pair or relationship presence. */
export async function hasEntityDirect(
  tx: Transaction,
  entity: Entity,
  kind: Tag | Relationship | Component,
  target?: Entity | typeof Wildcard,
): Promise<boolean> {
  await tx.exists(entity);

  if (!(await tx.mayReadSource(entity.id))) {
    return false;
  }

  if (target === Wildcard) {
    if (kind.kind === "tag") {
      throw new ValidationError(
        "wildcard target requires a relationship or component",
      );
    }

    tx.assertDefinition(kind, kind.kind);
    const rows = await tx.queryRows(
      tx.definitions,
      [
        {
          id: pair(kind, Wildcard),
          source: entity.id,
          self: true,
          mode: "required",
        },
      ],
      false,
      entity,
    );
    return rows.length > 0;
  }

  if (target === undefined && kind.kind === "component") {
    tx.assertDefinition(kind, "component");
    return (await txGetComponent(tx, entity.id, kind.name)) !== undefined;
  }

  if (target !== undefined && kind.kind === "component") {
    tx.assertDefinition(kind, "component");
    await tx.exists(target);
    return (
      (await tx.mayReadSource(target.id)) &&
      (await txGetPair(tx, entity.id, kind.name, target.id)) !== undefined
    );
  }

  if (target === undefined) {
    tx.assertDefinition(kind, "tag");
    return txHasTag(tx, entity.id, kind.name);
  }

  tx.assertDefinition(kind, "relationship");
  await tx.exists(target);
  return (
    (await tx.mayReadSource(target.id)) &&
    txHasEdge(tx, entity.id, kind.name, target.id)
  );
}

/** Check direct or inherited tag/component/relationship presence on `entity`. */
export async function hasEntity(
  tx: Transaction,
  entity: Entity,
  kind: Tag | Relationship | Component,
  target?: Entity | typeof Wildcard,
): Promise<boolean> {
  if (await tx.run(() => hasEntityDirect(tx, entity, kind, target))) {
    return true;
  }

  if (target !== undefined || !tx.definitions.isInheritable(kind)) {
    return false;
  }

  return tx.run(
    async () =>
      (await tx.mayReadSource(entity.id)) &&
      hasInherited(entity.id, tx.isaGraph(), async (id) =>
        kind.kind === "component"
          ? (await txGetComponent(tx, id, kind.name)) !== undefined
          : await txHasTag(tx, id, kind.name),
      ),
  );
}

/** Enumerate each readable concrete pair of `component` with detached values. */
export async function readEntityPairs<T>(
  tx: Transaction,
  entity: Entity,
  component: Component<T>,
): Promise<{ target: Entity; value: T }[]> {
  await tx.exists(entity);
  tx.assertDefinition(component, "component");
  const ids = (await tx.mayReadSource(entity.id))
    ? await tx.readableIds(await txPairTargets(tx, entity.id, component.name))
    : [];
  const result: { target: Entity; value: T }[] = [];

  for (const id of ids) {
    const target = tx.handle(entityIdSchema.parse(id));
    const raw = await txGetPair(tx, entity.id, component.name, id);
    const value = component.schema.parse(raw);
    assertValue(value, component.schema);
    result.push({ target, value: structuredClone(value) });
  }

  return result;
}

/** Relationship targets the actor may read; none when the entity itself is unreadable. */
export async function readableEntityTargets(
  tx: Transaction,
  entity: Entity,
  relationship: Relationship,
): Promise<EntityId[]> {
  return (await tx.mayReadSource(entity.id))
    ? tx.readableIds(await tx.txTargets(entity.id, relationship.name))
    : [];
}

/** Visit immediate readable ChildOf children with transaction-owned handles. */
export async function visitEntityChildren(
  tx: Transaction,
  entity: Entity,
  visit: (child: Entity) => unknown,
): Promise<void> {
  await tx.exists(entity);
  const children = (await tx.mayReadSource(entity.id))
    ? await tx.readableIds(await internalReadsOf(tx).childIds(entity.id))
    : [];

  for (const child of children) {
    await visit(tx.handle(entityIdSchema.parse(child)));
  }
}
