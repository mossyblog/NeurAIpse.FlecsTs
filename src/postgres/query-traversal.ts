import { childOfName } from "../ecs/definition";
import { InvariantError } from "../ecs/errors";
import type { StorageQueryTerm } from "../ecs/query-storage";
import type { Bind } from "./query-sql";

/** Physical table classification for an ECS storage query term. */
export type TermRelation =
  | "child_of"
  | "relationship"
  | "data_pair"
  | "component"
  | "tag";

/** Column mapping for one physical relation backing a query term. */
export type TermColumnSpec = Readonly<{
  source: string;
  key: string | undefined;
  target: string | undefined;
  value: string;
}>;

/** Classify a normalized storage query term into its backing physical table. */
export function classifyTerm(term: StorageQueryTerm): TermRelation {
  if (term.kind === "relationship" && term.name === childOfName) {
    return "child_of";
  }

  if (term.kind === "relationship") {
    return "relationship";
  }

  if (term.kind === "component" && term.target !== undefined) {
    return "data_pair";
  }

  return term.kind === "component" ? "component" : "tag";
}

/** Return the source, key, target, and value column expressions for a term relation. */
export function termSpec(kind: TermRelation, alias: string): TermColumnSpec {
  switch (kind) {
    case "child_of":
      return {
        source: "id",
        key: undefined,
        target: "parent_id",
        value: "NULL::jsonb",
      };
    case "relationship":
      return {
        source: "source",
        key: "relationship",
        target: "target",
        value: "NULL::jsonb",
      };
    case "data_pair":
      return {
        source: "source",
        key: "component",
        target: "target",
        value: `${alias}.value`,
      };
    case "component":
      return {
        source: "entity_id",
        key: "name",
        target: undefined,
        value: `${alias}.value`,
      };
    case "tag":
      return {
        source: "entity_id",
        key: "name",
        target: undefined,
        value: "NULL::jsonb",
      };
  }
}

function buildTraversalParts(
  term: StorageQueryTerm,
  kind: TermRelation,
  ownerExpr: string,
  bind: Bind,
  grantFilter?: (entityExpr: string) => string,
  hidden?: string,
) {
  const spec = termSpec(kind, "d");
  const predicates = ["d.tenant_id=$1"];

  if (spec.key) {
    predicates.push(`d.${spec.key}=${bind(term.name)}`);
  }

  if (spec.target && term.target !== undefined && term.target !== "*") {
    predicates.push(`d.${spec.target}=${bind(term.target)}::uuid`);
  } else if (kind === "child_of") {
    predicates.push("d.parent_id IS NOT NULL");
  }

  const readable = (entity: string) =>
    (grantFilter ? ` AND ${grantFilter(entity)}` : "") +
    (hidden ? ` AND NOT (${entity}=ANY(${hidden}))` : "");

  return {
    fields: `true AS present, ${spec.target ? `d.${spec.target}` : "NULL::uuid"} AS target, ${spec.value} AS value`,
    predicate: `${predicates.join(" AND ")} AND d.${spec.source}`,
    reportedSource: term.source
      ? "n.id"
      : "CASE WHEN n.depth > 0 THEN n.id END",
    readableParent: readable("p.id"),
    // A wildcard target the actor cannot read is no match (D7), so a page is never short of it.
    targetGrant:
      grantFilter && spec.target && term.target === "*"
        ? ` AND ${grantFilter(`d.${spec.target}`)}`
        : "",
    // By induction every row in `ancestors` is readable; avoid redundant grant checks on the worktable.
    ownerGuard:
      term.source !== undefined && (grantFilter || hidden)
        ? ` WHERE true${readable(ownerExpr)}`
        : "",
  };
}

/**
 * Build the recursive CTE SQL that resolves an upward traversal term in Flecs pre-order
 * (depth-first over bases in creation order), stopping at unreadable or hidden ancestors.
 */
export function traversalMatch(
  term: StorageQueryTerm,
  ownerExpr: string,
  bind: Bind,
  grantFilter?: (entityExpr: string) => string,
  hidden?: string,
): string {
  const traversal = term.traversal;

  if (!traversal) {
    throw new InvariantError("traversal term missing traversal metadata");
  }

  const kind = classifyTerm(term);
  const table =
    kind === "child_of"
      ? ("jarvis.entities" as const)
      : kind === "relationship"
        ? ("jarvis.edges" as const)
        : kind === "data_pair"
          ? ("jarvis.pair_values" as const)
          : kind === "component"
            ? ("jarvis.components" as const)
            : ("jarvis.tags" as const);
  const { relationship: upward, includeSelf } = traversal;
  const parts = buildTraversalParts(
    term,
    kind,
    ownerExpr,
    bind,
    grantFilter,
    hidden,
  );

  return `WITH RECURSIVE ancestors(id, depth, visited, route, ambiguous) AS (
            SELECT ${ownerExpr}, 0, ARRAY[${ownerExpr}]::uuid[], ARRAY[]::bigint[], false${parts.ownerGuard}
            UNION ALL
            SELECT p.id, a.depth + 1, array_append(a.visited, p.id),
              array_append(a.route, coalesce(p.creation_ordinal, 0)),
              a.ambiguous OR p.ambiguous
            FROM ancestors a JOIN LATERAL (
              SELECT p.id, p.creation_ordinal, false AS ambiguous
              FROM jarvis.entities d
              JOIN jarvis.entities p ON p.tenant_id=d.tenant_id AND p.id=d.parent_id
              WHERE ${upward === childOfName ? "true" : "false"}
                AND d.tenant_id=e.tenant_id AND d.id=a.id
              UNION ALL
              SELECT p.id, p.creation_ordinal,
                (p.creation_ordinal IS NULL AND
                  count(*) FILTER (WHERE p.creation_ordinal IS NULL) OVER () > 1) AS ambiguous
              FROM jarvis.edges edge
              JOIN jarvis.entities p ON p.tenant_id=edge.tenant_id AND p.id=edge.target
              WHERE ${upward === childOfName ? "false" : "true"}
                AND edge.tenant_id=e.tenant_id AND edge.source=a.id
                AND edge.relationship=${bind(upward)}
            ) p ON true
            WHERE NOT (p.id=ANY(a.visited))${parts.readableParent}
          ), nearest AS (
            SELECT a.id, a.depth, a.ambiguous FROM ancestors a
            WHERE ${includeSelf ? "true" : "a.depth > 0"}
              AND EXISTS (SELECT 1 FROM ${table} d WHERE ${parts.predicate}=a.id${parts.targetGrant})
            ORDER BY a.route, a.visited LIMIT 1
          )
          SELECT ${parts.fields}, ${parts.reportedSource} AS source, n.ambiguous
          FROM nearest n CROSS JOIN ${table} d
          WHERE ${parts.predicate}=n.id${parts.targetGrant}`;
}
