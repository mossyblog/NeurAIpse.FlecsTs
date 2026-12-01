import type { EntityId } from "../contracts/context";
import { IdentifierName } from "./definition";
import type { Definition } from "./definition";
import { InvariantError, StorageConflict } from "./errors";
import type { Pair } from "./query";
import type { StorageTypeEntry } from "./storage";
import type { Transaction } from "./transaction";
import { internalReadsOf } from "./transaction-internals";

/** One entry of an entity's type: a definition, a concrete pair or the identifier name. */
export type EntityTypeEntry = Definition | Pair | typeof IdentifierName;

function validateTypeEntries(
  entries: readonly StorageTypeEntry[],
  definitions: readonly Definition[],
): void {
  for (const entry of entries) {
    if (entry.kind === "name") {
      continue;
    }

    const kind = entry.kind === "componentPair" ? "component" : entry.kind;

    if (
      !definitions.some(
        (definition) =>
          definition.kind === kind && definition.name === entry.name,
      )
    ) {
      throw new InvariantError("unregistered type ID");
    }

    if (
      (entry.kind === "relationship" || entry.kind === "componentPair") !==
      (entry.target !== undefined)
    ) {
      throw new InvariantError("invalid type entry");
    }
  }
}

async function appendPairTypeEntries(
  tx: Transaction,
  id: EntityId,
  definitions: readonly Definition[],
  pairs: readonly StorageTypeEntry[],
  result: EntityTypeEntry[],
): Promise<void> {
  const reads = internalReadsOf(tx);

  for (const definition of definitions) {
    if (definition.kind === "tag") {
      continue;
    }

    const kind =
      definition.kind === "component" ? "componentPair" : "relationship";
    const expected = pairs
      .filter((entry) => entry.kind === kind && entry.name === definition.name)
      .map((entry) => ("target" in entry ? entry.target : undefined));

    if (!expected.length) {
      continue;
    }

    const actual =
      definition.kind === "component"
        ? await reads.pairTargets(id, definition.name)
        : await tx.txTargets(id, definition.name);

    if (
      expected.length !== actual.length ||
      expected.some((target) => !actual.includes(target as EntityId))
    ) {
      throw StorageConflict.race("type pair enumeration changed");
    }

    const visible = tx.hasRowFilter() ? await tx.readableIds(actual) : actual;
    result.push(...visible.map((target) => tx.pair(definition, target)));
  }
}

/**
 * Enumerate an entity's direct type IDs in registry definition order, cross-checking the
 * physical entries storage reports against the registry and against each pair's targets.
 */
export async function enumerateEntityType(
  tx: Transaction,
  id: EntityId,
): Promise<readonly EntityTypeEntry[]> {
  const entries = await internalReadsOf(tx).typeEntries(id);
  const definitions = tx.tenantDefinitions();
  validateTypeEntries(entries, definitions);
  const result: EntityTypeEntry[] = [];

  for (const definition of definitions) {
    if (
      entries.some(
        (entry) =>
          entry.kind === definition.kind &&
          entry.kind !== "relationship" &&
          entry.name === definition.name,
      )
    ) {
      result.push(definition);
    }
  }

  if (entries.some((entry) => entry.kind === "name")) {
    result.push(IdentifierName);
  }

  const pairs = entries.filter(
    (entry) => entry.kind === "relationship" || entry.kind === "componentPair",
  );
  await appendPairTypeEntries(tx, id, definitions, pairs, result);
  return Object.freeze(result);
}
