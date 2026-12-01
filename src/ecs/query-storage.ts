import type { EntityId } from "../contracts/context";
import type { Definition } from "./definition";
import type { QueryTerm } from "./query";

export type ValuePredicate = Readonly<{
  path?: readonly string[];
  eq?: string | number | boolean | null;
  neq?: string | number | boolean | null;
  gt?: number | string;
  gte?: number | string;
  lt?: number | string;
  lte?: number | string;
  in?: readonly (string | number | boolean)[];
  contains?: string;
}>;

export type StorageQueryFilter = Readonly<{
  termIndex: number;
  predicate: ValuePredicate;
}>;

export type StorageQueryOrder = Readonly<{
  termIndex: number;
  direction: "asc" | "desc";
  valueType: "number" | "text";
  path?: readonly string[];
}>;

export type StorageQueryCursor = Readonly<{
  id: EntityId;
  ordinal: string | null;
  sortValue?: string | number | null;
  wildcardTargets?: readonly (EntityId | null)[];
}>;

export type StorageQueryAggregateSpec = Readonly<{
  count?: boolean;
  sumTermIndex?: number;
  minTermIndex?: number;
  maxTermIndex?: number;
  sumProductTermIndices?: readonly [number, number];
}>;

export type StorageQueryAggregateResult = Readonly<{
  count: number;
  sum?: number | null;
  min?: number | null;
  max?: number | null;
  sumProduct?: number | null;
}>;

export type StorageQueryTerm = Readonly<{
  kind: Definition["kind"];
  name: string;
  mode: QueryTerm["mode"];
  source?: EntityId;
  target?: EntityId | "*";
  traversal?: Readonly<{ relationship: string; includeSelf: boolean }>;
}>;

export type StorageQueryField = Readonly<{
  isSet: boolean;
  ambiguous?: boolean;
  source?: EntityId;
  target?: EntityId;
  value?: unknown;
}>;

export type StorageQueryOptions = Readonly<{
  resourcePermission?: string;
  /**
   * Entities the actor cannot read. An inherited lookup treats them as absent: a hidden entity
   * is never a source and its branch is not climbed, so the lookup falls through to the next
   * readable branch before any `filters`, `orderBy` or `limit` is applied. Storage that does
   * not honour it is still correct, because the caller hides what it returns; it just does not
   * fall through. Grant push-down needs no list: SQL asks the grant itself.
   */
  hiddenSources?: readonly EntityId[];
  includeArchived?: boolean;
  filters?: readonly StorageQueryFilter[];
  orderBy?: StorageQueryOrder;
  limit?: number;
  after?: StorageQueryCursor;
}>;

export type StorageQueryRow = Readonly<{
  entity: EntityId | null;
  fields: readonly StorageQueryField[];
  group?: string | null;
  ordinal?: string | null;
  sortValue?: string | number | null;
}>;
