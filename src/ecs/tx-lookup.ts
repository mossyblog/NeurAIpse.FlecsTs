import type { EntityId } from "../contracts/context";
import { entityIdSchema } from "../contracts/context";
import type { Component, Relationship, Tag } from "./definition";
import type { Entity } from "./entity";
import { parsePath } from "./entity-path";
import type { LookupFormat } from "./entity-path";
import { ValidationError } from "./errors";
import type { Transaction } from "./transaction";
import { internalReadsOf, internalStateOf } from "./transaction-internals";
import { assertValue } from "./value";

/** Resolve a named path relative to a live parent or the transaction's root. */
export async function lookupPathOf(
  tx: Transaction,
  path: string,
  scopeParent: Entity | undefined,
  explicitParent: Entity | undefined,
  format?: LookupFormat,
): Promise<Entity | undefined> {
  if (scopeParent) {
    await tx.existsReadable(scopeParent);
  }

  if (path === "") {
    return scopeParent;
  }

  const { absolute, parts } = parsePath(path, format);
  const reads = internalReadsOf(tx);
  const state = internalStateOf(tx);
  let scope = absolute ? undefined : scopeParent?.id;
  const recursive =
    format?.recursive ??
    (explicitParent === undefined && scopeParent !== undefined);
  const visited = new Set<EntityId>();

  for (;;) {
    let match = scope;

    for (const part of parts) {
      match = await reads.findNamedEntity(part, match);

      // A name only resolves through entities the actor may read (D7).
      if (match && !(await tx.mayReadSource(match))) {
        match = undefined;
      }

      if (!match) {
        break;
      }
    }

    if (match) {
      const checked = entityIdSchema.parse(match);
      state.markExists(checked);
      return tx.handle(checked);
    }

    if (!recursive || !scope) {
      return undefined;
    }

    if (visited.has(scope)) {
      throw new ValidationError("cyclic entity path");
    }

    visited.add(scope);
    [scope] = await tx.txTargets(scope, tx.definitions.childOf.name);

    if (scope && !(await tx.mayReadSource(scope))) {
      return undefined;
    }
  }
}

/** Enumerate wildcard pair matches as individually bound source/target rows. */
export async function queryPairsOf<T>(
  tx: Transaction,
  component: Component<T>,
): Promise<{ source: Entity; target: Entity; value: T }[]> {
  tx.assertDefinition(component, "component");
  const rows = await internalReadsOf(tx).queryPairs(component.name);
  const result: { source: Entity; target: Entity; value: T }[] = [];

  for (const row of rows) {
    if (
      !(await tx.mayReadSource(row.source)) ||
      !(await tx.mayReadSource(row.target))
    ) {
      continue;
    }

    const value = component.schema.parse(row.value);
    assertValue(value, component.schema);
    result.push({
      source: tx.handle(entityIdSchema.parse(row.source)),
      target: tx.handle(entityIdSchema.parse(row.target)),
      value: structuredClone(value),
    });
  }

  return result;
}

/** Match a single entity by registered tag(s) and follow a registered relationship. */
export async function matchTargetsOf(
  tx: Transaction,
  rawId: EntityId,
  tag: Tag,
  relationship: Relationship,
  requiredTag?: Tag,
): Promise<Entity[]> {
  const id = entityIdSchema.parse(rawId);
  tx.assertDefinition(tag, "tag");
  tx.assertDefinition(relationship, "relationship");

  if (requiredTag) {
    tx.assertDefinition(requiredTag, "tag");
  }

  const requiredTags =
    requiredTag && requiredTag !== tag
      ? [tag.name, requiredTag.name]
      : [tag.name];
  const state = internalStateOf(tx);
  const cached = state.knownMatchTargets(id, requiredTags, relationship.name);
  let ids: readonly EntityId[];

  if (cached) {
    ids = cached;
  } else {
    const read = await internalReadsOf(tx).matchTargets(
      id,
      requiredTags,
      relationship.name,
    );

    if (read.length) {
      state.markExists(id);

      for (const name of requiredTags) {
        state.setTag(id, name, true);
      }

      state.setEdges(id, relationship.name, read);

      for (const target of read) {
        state.markExists(target);
      }
    }

    ids = read;
  }

  const visible = (await tx.mayReadSource(id)) ? await tx.readableIds(ids) : [];
  return visible.map((target) => tx.handle(entityIdSchema.parse(target)));
}
