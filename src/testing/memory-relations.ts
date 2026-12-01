import { strict as assert } from "node:assert";
import { childOfName } from "../ecs/definition";
import { EntityPathConflictError, ValidationError } from "../ecs/errors";
import type { StorageTransaction } from "../ecs/storage";
import type { GrantCheck, RowOf, Rows } from "./memory-entities";
import {
  memoryAggregate,
  memoryQuery,
  type MemoryRow as Row,
} from "./memory-query";

function rowTypeEntries(entity: Row) {
  return [
    ...(entity.name ? [{ kind: "name" as const }] : []),
    ...(entity.parent
      ? [
          {
            kind: "relationship" as const,
            name: childOfName,
            target: entity.parent,
          },
        ]
      : []),
    ...[...entity.tags].map((name) => ({ kind: "tag" as const, name })),
    ...[...entity.edges].flatMap(([name, targets]) =>
      [...targets].map((target) => ({
        kind: "relationship" as const,
        name,
        target,
      })),
    ),
    ...[...entity.values.keys()].map((key) => {
      if (!key.startsWith("[")) {
        return { kind: "component" as const, name: key };
      }

      const [name, target] = JSON.parse(key) as [string, string];
      return { kind: "componentPair" as const, name, target };
    }),
  ];
}

/** Query, lock, introspection, and initialize-if-absent transaction methods. */
export function queryMethods(rows: Rows, row: RowOf, granted: GrantCheck) {
  return {
    async matchTargets(id, tags, relationship) {
      const entity = rows.get(id);
      return entity && tags.every((tag) => entity.tags.has(tag))
        ? this.targets(id, relationship)
        : [];
    },
    async lockEntities(ids) {
      return ids.every((id) => rows.has(id));
    },
    async typeEntries(id) {
      const entity = rows.get(id);
      return entity ? rowTypeEntries(entity) : [];
    },
    async initializeComponent(id, name, value) {
      const { values } = row(id);

      if (values.has(name)) {
        return false;
      }

      values.set(name, structuredClone(value));
      return true;
    },
    async initializePair(id, name, target, value) {
      row(target);
      return this.initializeComponent(
        id,
        JSON.stringify([name, target]),
        value,
      );
    },
    async query(terms, grouped, subject, options) {
      return memoryQuery(rows, terms, grouped, subject, options, granted);
    },
    async aggregateQuery(terms, spec, subject, options) {
      return memoryAggregate(rows, terms, spec, subject, options, granted);
    },
  } satisfies Partial<StorageTransaction> & ThisType<StorageTransaction>;
}

/** Pair-component storage methods backed by JSON-encoded `(name, target)` value keys. */
export function pairMethods(rows: Rows, row: RowOf) {
  return {
    async queryPairs(name) {
      return [...rows].flatMap(([source, data]) =>
        [...data.values]
          .filter(([key]) => key.startsWith("["))
          .map(([key, value]) => ({
            source,
            pair: JSON.parse(key) as [string, string],
            value,
          }))
          .filter(({ pair }) => pair[0] === name)
          .map(({ source, pair, value }) => ({
            source,
            target: pair[1],
            value: structuredClone(value),
          })),
      );
    },
    async setPair(id, name, target, value) {
      row(target);
      row(id).values.set(
        JSON.stringify([name, target]),
        structuredClone(value),
      );
    },
    async getPair(id, name, target) {
      return structuredClone(
        row(id).values.get(JSON.stringify([name, target])),
      );
    },
    async removePair(id, name, target) {
      row(id).values.delete(JSON.stringify([name, target]));
    },
    async pairTargets(id, name) {
      return [...(rows.get(id)?.values.keys() ?? [])]
        .filter((key) => key.startsWith("["))
        .map((key) => JSON.parse(key) as [string, string])
        .filter(([component]) => component === name)
        .map(([, target]) => target)
        .sort();
    },
  } satisfies Partial<StorageTransaction> & ThisType<StorageTransaction>;
}

/** Component value read/write/remove and tag removal methods. */
export function valueMethods(rows: Rows, row: RowOf) {
  return {
    async removeTag(id, tag) {
      row(id).tags.delete(tag);
    },
    async setComponent(id, name, value) {
      row(id).values.set(name, structuredClone(value));
    },
    async getComponent(id, name) {
      return structuredClone(rows.get(id)?.values.get(name));
    },
    async removeComponent(id, name) {
      row(id).values.delete(name);
    },
  } satisfies Partial<StorageTransaction> & ThisType<StorageTransaction>;
}

async function addChildOfEdge(
  row: RowOf,
  findNamedEntity: StorageTransaction["findNamedEntity"],
  id: string,
  target: string,
): Promise<void> {
  const r = row(id);

  for (
    let parent: string | undefined = target;
    parent;
    parent = row(parent).parent
  ) {
    if (parent === id) {
      throw new ValidationError("invalid ChildOf parent");
    }
  }

  if (
    r.name &&
    (await findNamedEntity(r.name, target)) &&
    r.parent !== target
  ) {
    throw new EntityPathConflictError();
  }

  r.parent = target;
}

/** Relationship edge and ChildOf parent mutation and inspection methods. */
export function edgeMethods(rows: Rows, row: RowOf) {
  return {
    async addEdge(id, name, target) {
      row(target);

      if (name === childOfName) {
        await addChildOfEdge(
          row,
          (entityName, parent) => this.findNamedEntity(entityName, parent),
          id,
          target,
        );
        return;
      }

      const r = row(id);

      if (!r.edges.has(name)) {
        r.edges.set(name, new Set());
      }

      const targets = r.edges.get(name);
      assert.ok(targets);
      targets.add(target);
    },
    async removeEdge(id, name, target) {
      if (name === childOfName) {
        const r = row(id);

        if (r.parent === target) {
          if (r.name && (await this.findNamedEntity(r.name))) {
            throw new EntityPathConflictError();
          }

          delete r.parent;
        }

        return;
      }

      row(id).edges.get(name)?.delete(target);
    },
    async hasEdge(id, name, target) {
      return (await this.targets(id, name)).includes(target);
    },
    async targets(id, name) {
      const r = rows.get(id);

      if (name === childOfName) {
        return r?.parent ? [r.parent] : [];
      }

      const linked = r?.edges.get(name);
      return linked
        ? [...rows.keys()].filter((candidate) => linked.has(candidate))
        : [];
    },
  } satisfies Partial<StorageTransaction> & ThisType<StorageTransaction>;
}
