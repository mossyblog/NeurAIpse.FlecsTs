import type { Component, Relationship, Tag } from "./definition";
import type {
  Pair,
  Query,
  QueryAggregateResult,
  QueryAggregateSpec,
  QueryField,
  QueryGroup,
  QueryPage,
  QueryRow,
  QueryTerm,
  Wildcard,
} from "./query";
import type { ValuePredicate } from "./query-storage";
import type { Transaction } from "./transaction";
import type { Entity } from "./transaction";

export interface ReadEntity
  extends Pick<Entity, "id" | "getName" | "isAlive" | "isArchived"> {
  getPath(
    options?: Omit<
      NonNullable<Parameters<Entity["getPath"]>[0]>,
      "relativeTo"
    > & { relativeTo?: ReadEntity },
  ): Promise<string | undefined>;
  get<T>(
    component: Component<T>,
    target?: ReadEntity | typeof Wildcard,
  ): Promise<T | undefined>;
  has(
    kind: Tag | Relationship | Component,
    target?: ReadEntity | typeof Wildcard,
  ): Promise<boolean>;
  owns(
    kind: Tag | Relationship | Component,
    target?: ReadEntity | typeof Wildcard,
  ): Promise<boolean>;
  target(
    relationship: Relationship,
    index?: number,
  ): Promise<ReadEntity | undefined>;
  targets(relationship: Relationship): Promise<ReadEntity[]>;
  pairs<T>(
    component: Component<T>,
  ): Promise<{ target: ReadEntity; value: T }[]>;
  children(visit: (child: ReadEntity) => unknown): Promise<void>;
  type(): Promise<
    readonly (
      | Exclude<Awaited<ReturnType<Entity["type"]>>[number], Pair>
      | ReadPair
    )[]
  >;
}

type ReadEndpoint = Exclude<Pair["target"], Entity> | ReadEntity;
interface ReadPair extends Omit<Pair, "target"> {
  readonly target: ReadEndpoint;
}
type ReadQueryId = Exclude<QueryTerm["id"], Pair> | ReadPair;
type ReadSource = { source?: ReadEndpoint; up?: Relationship; self?: boolean };
interface ReadQueryField extends Omit<QueryField, "source" | "target"> {
  readonly source?: ReadEntity;
  readonly target?: ReadEntity;
}
interface ReadQueryRow
  extends Omit<QueryRow, "entity" | "fields" | "has" | "target"> {
  readonly entity: ReadEntity;
  readonly fields: readonly ReadQueryField[];
  has(kind: Tag | Relationship | Component | ReadPair): boolean;
  target(relationship: Relationship): ReadEntity | undefined;
}
interface ReadQueryGroup extends Omit<QueryGroup, "rows" | "fields"> {
  readonly rows: readonly ReadQueryRow[];
  readonly fields: readonly ReadQueryField[];
}
interface ReadQueryPage extends Omit<QueryPage, "rows"> {
  readonly rows: readonly ReadQueryRow[];
}
export interface ReadQuery {
  term(id: ReadQueryId, options?: ReadSource): this;
  not(id?: ReadQueryId, options?: ReadSource): this;
  optional(id?: ReadQueryId, options?: ReadSource): this;
  up(...args: Parameters<Query["up"]>): this;
  where(component: Component, predicate: ValuePredicate): this;
  orderBy(
    component: Component,
    direction?: "asc" | "desc",
    path?: readonly string[],
  ): this;
  limit(count: number): this;
  after(cursor: string): this;
  includeArchived(include?: boolean): this;
  granted(permission: string): this;
  each(visit: (row: ReadQueryRow) => unknown): Promise<void>;
  each(
    options: { fieldsOnly: true },
    visit: (fields: readonly ReadQueryField[]) => unknown,
  ): Promise<void>;
  iter(visit: (group: ReadQueryGroup) => unknown): Promise<void>;
  page(): Promise<ReadQueryPage>;
  count(): Promise<number>;
  aggregate(spec: QueryAggregateSpec): Promise<QueryAggregateResult>;
}

export interface ReadTransaction
  extends Pick<
    Transaction,
    | "entityExists"
    | "hasResourceAccess"
    | "hasOperationAccess"
    | "projectionRevision"
  > {
  lookup(
    path: string,
    parent?: ReadEntity,
    format?: Parameters<Transaction["lookup"]>[2],
  ): Promise<ReadEntity | undefined>;
  entityById(id: Parameters<Transaction["entityById"]>[0]): Promise<ReadEntity>;
  history(
    target: ReadEntity | Parameters<Transaction["entityById"]>[0],
    options?: Parameters<Transaction["history"]>[1],
  ): ReturnType<Transaction["history"]>;
  query(terms?: readonly ReadQueryId[]): ReadQuery;
  pair(definition: Component | Relationship, target: ReadEndpoint): ReadPair;
  queryPairs<T>(
    component: Component<T>,
  ): Promise<{ source: ReadEntity; target: ReadEntity; value: T }[]>;
  matchTargets(
    ...args: Parameters<Transaction["matchTargets"]>
  ): Promise<ReadEntity[]>;
}

export interface GuardTransaction extends ReadTransaction {
  requirePublication(view: string): void;
  requireVisibilityInvalidation(): void;
}
