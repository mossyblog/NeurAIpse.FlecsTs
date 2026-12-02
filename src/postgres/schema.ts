import type { PoolClient } from "pg";
import { InvariantError } from "../ecs/errors";

const sqlIdentifierPattern = /^[a-z_][a-z0-9_]{0,62}$/;
const sqlStatePattern = /^[A-Z0-9]{5}$/;

const defaultSchemaName = "flecs";
const defaultRuntimeRole = "flecs_runtime";
const defaultProvisionerRole = "flecs_provisioner";
const defaultGucPrefix = "flecs";
const defaultRefusalSqlStates: readonly string[] = Object.freeze([
  "FS001",
  "FS002",
  "FS003",
]);

const defaultSchemaObjectPattern =
  /\bflecs\.(entities|tags|components|edges|pair_values|entity_history|memberships|features|resource_grants|receipts|stream_heads|stream_events|stream_views|stream_cursors|durable_events|entity_creation_ordinal|bump_stream_visibility|security_superuser_actors|security_membership_add|security_membership_remove)\b/g;

/** Optional PostgreSQL schema, role, GUC prefix, and refusal SQLSTATE overrides for host or multi-schema deployments. */
export type PostgresSchemaConfig = Readonly<{
  schema?: string;
  runtimeRole?: string;
  provisionerRole?: string;
  gucPrefix?: string;
  refusalSqlStates?: readonly string[];
}>;

/** Validated, fully resolved PostgreSQL schema, role, GUC, and refusal SQLSTATE configuration. */
export type ResolvedPostgresSchema = Readonly<{
  schema: string;
  runtimeRole: string;
  provisionerRole: string;
  gucPrefix: string;
  tenantSetting: string;
  actorSetting: string;
  actorSettingSql: string;
  refusalSqlStates: ReadonlySet<string>;
  isDefault: boolean;
}>;

function validateSqlIdentifier(value: string, label: string): string {
  if (!sqlIdentifierPattern.test(value)) {
    throw new InvariantError(`invalid PostgreSQL ${label} identifier`);
  }

  return value;
}

function validateRefusalSqlStates(
  states: readonly string[],
): ReadonlySet<string> {
  const result = new Set<string>();

  for (const state of states) {
    if (!sqlStatePattern.test(state)) {
      throw new InvariantError("invalid PostgreSQL SQLSTATE");
    }

    result.add(state);
  }

  return result;
}

function sameRefusalSqlStates(states: ReadonlySet<string>): boolean {
  return (
    states.size === defaultRefusalSqlStates.length &&
    defaultRefusalSqlStates.every((state) => states.has(state))
  );
}

/** Default standalone FlecsTs PostgreSQL schema, role, GUC, and refusal SQLSTATE configuration. */
export const defaultPostgresSchema: ResolvedPostgresSchema = Object.freeze({
  schema: defaultSchemaName,
  runtimeRole: defaultRuntimeRole,
  provisionerRole: defaultProvisionerRole,
  gucPrefix: defaultGucPrefix,
  tenantSetting: `${defaultGucPrefix}.tenant_id`,
  actorSetting: `${defaultGucPrefix}.actor_id`,
  actorSettingSql: `nullif(current_setting('${defaultGucPrefix}.actor_id', true), '')::uuid`,
  refusalSqlStates: new Set(defaultRefusalSqlStates),
  isDefault: true,
});

/** Validate and resolve PostgreSQL schema, role, GUC, and refusal SQLSTATE configuration. */
export function resolvePostgresSchema(
  config?: PostgresSchemaConfig,
): ResolvedPostgresSchema {
  if (!config) {
    return defaultPostgresSchema;
  }

  const schema = validateSqlIdentifier(
    config.schema ?? defaultSchemaName,
    "schema",
  );
  const runtimeRole = validateSqlIdentifier(
    config.runtimeRole ?? defaultRuntimeRole,
    "runtimeRole",
  );
  const provisionerRole = validateSqlIdentifier(
    config.provisionerRole ?? defaultProvisionerRole,
    "provisionerRole",
  );
  const gucPrefix = validateSqlIdentifier(
    config.gucPrefix ?? schema,
    "gucPrefix",
  );
  const refusalSqlStates = validateRefusalSqlStates(
    config.refusalSqlStates ?? defaultRefusalSqlStates,
  );
  const isDefault =
    schema === defaultSchemaName &&
    runtimeRole === defaultRuntimeRole &&
    provisionerRole === defaultProvisionerRole &&
    gucPrefix === defaultGucPrefix &&
    sameRefusalSqlStates(refusalSqlStates);

  if (isDefault) {
    return defaultPostgresSchema;
  }

  const tenantSetting = `${gucPrefix}.tenant_id`;
  const actorSetting = `${gucPrefix}.actor_id`;
  return Object.freeze({
    schema,
    runtimeRole,
    provisionerRole,
    gucPrefix,
    tenantSetting,
    actorSetting,
    actorSettingSql: `nullif(current_setting('${actorSetting}', true), '')::uuid`,
    refusalSqlStates,
    isDefault: false,
  });
}

/** Rewrite default `flecs` SQL schema qualifiers and GUC names to a custom resolved schema configuration. */
export function rewriteSchemaSql(
  sql: string,
  resolved: ResolvedPostgresSchema,
): string {
  if (resolved.isDefault) {
    return sql;
  }

  return sql
    .replace(
      defaultSchemaObjectPattern,
      (_match, objectName: string) => `${resolved.schema}.${objectName}`,
    )
    .replaceAll("'flecs.tenant_id'", `'${resolved.tenantSetting}'`)
    .replaceAll("'flecs.actor_id'", `'${resolved.actorSetting}'`);
}

function rewriteQueryArgs(
  args: readonly unknown[],
  resolved: ResolvedPostgresSchema,
): unknown[] {
  const [first, ...rest] = args;

  if (typeof first === "string") {
    return [rewriteSchemaSql(first, resolved), ...rest];
  }

  if (
    typeof first === "object" &&
    first !== null &&
    "text" in first &&
    typeof (first as { text?: unknown }).text === "string"
  ) {
    const queryConfig = first as { text: string };
    return [
      { ...queryConfig, text: rewriteSchemaSql(queryConfig.text, resolved) },
      ...rest,
    ];
  }

  return [...args];
}

/** Wrap `client.query` so internal SQL statements target the configured custom schema and GUCs. */
export function bindSchemaClient(
  client: PoolClient,
  resolved: ResolvedPostgresSchema,
): PoolClient {
  if (resolved.isDefault) {
    return client;
  }

  const query = (...args: unknown[]) =>
    Reflect.apply(
      client.query,
      client,
      rewriteQueryArgs(args, resolved),
    ) as unknown;
  return new Proxy(client, {
    get(target, name) {
      if (name === "query") {
        return query;
      }

      const value: unknown = Reflect.get(target, name, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}
