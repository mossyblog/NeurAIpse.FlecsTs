// Physical storage inventory and reviewed operations for core FlecsTs migrations.
const coreTableColumns = Object.freeze({
  memberships: "tenant_id actor_id permissions",
  features: "tenant_id name enabled",
  entities: "tenant_id id name parent_id creation_ordinal archived_at",
  tags: "tenant_id entity_id name",
  components: "tenant_id entity_id name value",
  edges: "tenant_id source relationship target",
  resource_grants: "tenant_id actor_id resource_id permission",
  receipts:
    "tenant_id actor_id command key input_hash result_id result_payload created_at",
  pair_values: "tenant_id source component target value",
  stream_heads: "tenant_id position visibility replay_floor",
  stream_events: "tenant_id position view_key previous value",
  stream_views: "tenant_id view_key value position replay_floor",
  stream_cursors:
    "tenant_id actor_id view_key cursor visibility position issued_at",
  durable_events: "tenant_id event_id event_type payload created_at",
  entity_history:
    "tenant_id id entity_id tx_id actor_id command sequence ops snapshot created_at",
});

const defaultHistorical = [
  [
    "001_flecs_core.sql",
    "398a3e226dbd69543be8053f5af0dff64f312fcdd1cf4d6d7dec3d749028c41b",
  ],
];

/** Build the core migration inventory parameterized for a schema, roles and GUC prefix. */
export function createCoreMigrationInventory(options = {}) {
  const {
    schema = "flecs",
    runtimeRole = "flecs_runtime",
    provisionerRole = "flecs_provisioner",
    gucPrefix = schema,
    historical,
  } = options;
  const isDefaultConfig =
    schema === "flecs" &&
    runtimeRole === "flecs_runtime" &&
    provisionerRole === "flecs_provisioner" &&
    gucPrefix === "flecs";
  const resolvedHistorical =
    historical !== undefined
      ? historical instanceof Map
        ? new Map(historical)
        : new Map(historical)
      : isDefaultConfig
        ? new Map(defaultHistorical)
        : new Map();
  const searchPath = `SET search_path = pg_catalog, ${schema}, pg_temp`;

  return {
    schema,
    runtimeRole,
    provisionerRole,
    gucPrefix,
    tables: new Map(
      Object.entries(coreTableColumns).map(([table, columns]) => [
        `${schema}.${table}`,
        new Set(columns.split(" ")),
      ]),
    ),
    historical: resolvedHistorical,
    sequences: new Set([`${schema}.entity_creation_ordinal`]),
    functions: new Set([
      `${schema}.bump_stream_visibility`,
      `${schema}.security_superuser_actors`,
      `${schema}.security_membership_add`,
      `${schema}.security_membership_remove`,
    ]),
    retiredTables: new Set(),
    retiredColumns: new Map(),
    retiredSequences: new Set(),
    retiredFunctions: new Set(),
    tableConstraints: new Set([
      "constraint",
      "primary",
      "unique",
      "check",
      "foreign",
      "exclude",
    ]),
    reviewedSchemas: new Set([schema]),
    reviewedRoles: [
      `CREATE ROLE ${provisionerRole} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT`,
    ],
    reviewedPolicyChanges: [
      `ALTER POLICY membership_actor ON ${schema}.memberships TO ${runtimeRole}`,
      `ALTER POLICY grant_actor ON ${schema}.resource_grants TO ${runtimeRole}`,
    ],
    reviewedCustomPolicies: [],
    reviewedProvisionerGrants: [
      `GRANT USAGE ON SCHEMA ${schema} TO ${provisionerRole}`,
      `GRANT SELECT, INSERT, DELETE ON ${schema}.memberships TO ${provisionerRole}`,
      `GRANT SELECT, DELETE ON ${schema}.resource_grants TO ${provisionerRole}`,
      `GRANT SELECT ON ${schema}.entities TO ${provisionerRole}`,
      `GRANT SELECT ON ${schema}.tags TO ${provisionerRole}`,
      `GRANT SELECT ON ${schema}.components TO ${provisionerRole}`,
      `GRANT SELECT ON ${schema}.edges TO ${provisionerRole}`,
      `GRANT SELECT ON ${schema}.pair_values TO ${provisionerRole}`,
      `GRANT SELECT, INSERT, UPDATE ON ${schema}.stream_heads TO ${provisionerRole}`,
      `GRANT EXECUTE ON FUNCTION ${schema}.security_superuser_actors() TO ${provisionerRole}`,
    ],
    reviewedFunctionDefinitions: {
      [`${schema}.security_superuser_actors`]: {
        signature: `${schema}.security_superuser_actors()`,
        header: `CREATE FUNCTION ${schema}.security_superuser_actors() RETURNS SETOF uuid LANGUAGE sql STABLE ${searchPath} AS`,
      },
      [`${schema}.security_membership_add`]: {
        signature: `${schema}.security_membership_add(uuid)`,
        header: `CREATE FUNCTION ${schema}.security_membership_add(p_actor uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER ${searchPath} AS`,
      },
      [`${schema}.security_membership_remove`]: {
        signature: `${schema}.security_membership_remove(uuid)`,
        headers: [
          `CREATE FUNCTION ${schema}.security_membership_remove(p_actor uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER ${searchPath} AS`,
          `CREATE OR REPLACE FUNCTION ${schema}.security_membership_remove(p_actor uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER ${searchPath} AS`,
        ],
      },
    },
    definerFunctions: new Set([
      `${schema}.security_membership_add`,
      `${schema}.security_membership_remove`,
    ]),
    reviewedFunctionAlterations: [
      `ALTER FUNCTION ${schema}.security_membership_add(uuid) OWNER TO ${provisionerRole}`,
      `ALTER FUNCTION ${schema}.security_membership_remove(uuid) OWNER TO ${provisionerRole}`,
      `ALTER FUNCTION ${schema}.bump_stream_visibility() ${searchPath}`,
    ],
  };
}

const defaultInventory = createCoreMigrationInventory();

export const {
  tables,
  historical,
  sequences,
  functions,
  retiredTables,
  retiredColumns,
  retiredSequences,
  retiredFunctions,
  tableConstraints,
  reviewedSchemas,
  reviewedRoles,
  reviewedPolicyChanges,
  reviewedCustomPolicies,
  reviewedProvisionerGrants,
  reviewedFunctionDefinitions,
  definerFunctions,
  reviewedFunctionAlterations,
} = defaultInventory;
