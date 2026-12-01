import type { EntityId } from "../contracts/context";
import type { Component, Relationship } from "./definition";
import { findInherited } from "./inheritance";
import { attachRowAccessors, Wildcard } from "./query";
import type { Pair, QueryField, QueryId, QueryRow, QueryTerm } from "./query";
import { endpointId } from "./query-id";
import { txGetComponent, txGetPair, txHasTag } from "./store-reads";
import type { Transaction } from "./transaction";
import { internalReadsOf } from "./transaction-internals";
import { assertValue } from "./value";

/** The value a stored component holds, parsed by its schema and detached. */
function parsed(component: Component, raw: unknown): unknown {
  const value = component.schema.parse(raw);
  assertValue(value, component.schema);
  return structuredClone(value);
}

/**
 * The fields one term gives the subject: none when the term does not match, one for a tag, a
 * component or a concrete pair, and one per target for a wildcard pair. An inheritable tag or
 * component the subject lacks is looked up on its IsA bases (depth-first, first match wins) and
 * the field names the base as its `source`. Pair terms are the subject's own.
 */
async function fieldsOf(
  tx: Transaction,
  subject: EntityId,
  id: QueryId,
): Promise<QueryField[]> {
  if (id.kind === "pair") {
    return pairFields(tx, subject, id);
  }

  if (id.kind === "relationship") {
    return [];
  }

  // What an entity holds of the term by itself: `undefined` when nothing, `{}` for a tag, the value for a component.
  const read = async (
    entity: EntityId,
  ): Promise<{ value?: unknown } | undefined> => {
    if (id.kind === "tag") {
      return (await txHasTag(tx, entity, id.name)) ? {} : undefined;
    }

    const raw = await txGetComponent(tx, entity, id.name);
    return raw === undefined ? undefined : { value: parsed(id, raw) };
  };

  const own = await read(subject);

  if (own) {
    return [{ isSet: true, ...own }];
  }

  if (!tx.definitions.isInheritable(id)) {
    return [];
  }

  const via: { base?: EntityId } = {};
  const found = await findInherited(subject, tx.isaGraph(), async (base) => {
    const hit = await read(base);

    if (hit) {
      via.base = base;
    }

    return hit;
  });

  return found && via.base
    ? [{ isSet: true, source: tx.handle(via.base), ...found }]
    : [];
}

/** The subject's own pairs a pair term matches, one field per matching target. */
async function pairFields(
  tx: Transaction,
  subject: EntityId,
  id: Pair,
): Promise<QueryField[]> {
  const definition: Component | Relationship = id.definition;
  const wanted = id.target === Wildcard ? undefined : endpointId(id.target);
  const reads = internalReadsOf(tx);
  const targets =
    definition.kind === "relationship"
      ? await tx.txTargets(subject, definition.name)
      : await reads.pairTargets(subject, definition.name);
  const fields: QueryField[] = [];

  for (const target of targets) {
    if (wanted !== undefined && target !== wanted) {
      continue;
    }

    if (definition.kind === "relationship") {
      fields.push({ isSet: true, target: tx.handle(target) });
      continue;
    }

    const raw = await txGetPair(tx, subject, definition.name, target);

    if (raw !== undefined) {
      fields.push({
        isSet: true,
        target: tx.handle(target),
        value: parsed(definition, raw),
      });
    }
  }

  return fields;
}

/**
 * Evaluate observer terms against one entity, in memory (ecs-core.md D3b/D6). The terms are
 * answered from the attempt's store, which a flush point has already brought in step with
 * storage, so a removal being announced (before it is applied) still matches; no query runs
 * against storage. Like a query pinned to one subject, an archived entity is matched. Each
 * wildcard pair term contributes one row per target.
 * @param tx - Command transaction the observer was notified on.
 * @param terms - The observer's terms; the entity must match every one.
 * @param subject - The entity the event is about.
 * @returns One row per combination of matching fields; empty when the entity does not match.
 */
export async function matchSubject(
  tx: Transaction,
  terms: readonly QueryId[],
  subject: EntityId,
): Promise<QueryRow[]> {
  if (!terms.length) {
    return [];
  }

  let combinations: QueryField[][] = [[]];

  for (const id of terms) {
    const options = await fieldsOf(tx, subject, id);

    if (!options.length) {
      return [];
    }

    combinations = combinations.flatMap((prefix) =>
      options.map((field) => [...prefix, field]),
    );
  }

  const required = terms.map<QueryTerm>((id) => ({ id, mode: "required" }));
  const entity = tx.handle(subject);
  return combinations.map((fields) =>
    attachRowAccessors({ entity, fields }, required),
  );
}
