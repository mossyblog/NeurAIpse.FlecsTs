// Physical storage inventory and reviewed operations for core FlecsTs migrations.
export const tables = new Map([
  ...Object.entries({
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
  }).map(([table, columns]) => [
    `jarvis.${table}`,
    new Set(columns.split(" ")),
  ]),
]);

export const historical = new Map([
  [
    "001_step3.sql",
    "58ed86eb82010c84cd9ed2b4432241cd60411cf6c9e37fdde2db5b7cf1d63a63",
  ],
  [
    "002_membership_actor.sql",
    "08bdc20d7b91f1419b73f5ac504d57342f4b1c3291dadc4e37ea5104792d6daa",
  ],
  [
    "003_resource_grants.sql",
    "04278476c2d0b959ee49242eed2f845addd4244a8f1d0ba52dcddd069709af6e",
  ],
  [
    "004_pair_values.sql",
    "17ece3838daed7ab2d14f26119711867ddaadda91dbdb8cf331f28a5a6b8b40d",
  ],
  [
    "20261120124541_entity_hierarchy.sql",
    "0679f9fa7f733844f64b8c765befe1902bdab1f725148c15807dc052f34bf6ae",
  ],
  [
    "20261120130649_entity_creation_order.sql",
    "c27f0e5f2ca20d8420dbf4de18742477e377efb898c538a485b3d1cd751d608d",
  ],
  [
    "20261120132445_stream_journal.sql",
    "866d97e03280c0c45212dec161b5680f88b9681a6f2d915a677b463116a49df6",
  ],
  [
    "20261120135248_durable_events.sql",
    "49e54f0646ae78f7ffacdb1b42288ee40d29ae5096ce8555374b4bce9e2cb5b5",
  ],
  [
    "20261121000000_definition_ordinals.sql",
    "76d588771af71d247083546bdd718bcce1444b5fee2e1c5e6beba0e79e57eea3",
  ],
  [
    "20261121000100_shared_ordinals.sql",
    "97cc298d659479147ee7fbb22d5843bfadf84ec5af2a1e941a4e2a032134fb15",
  ],
  [
    "20261121000200_entity_identities.sql",
    "26f09bb054d3d3caa03df243c163614579e23a4b73d54ce66ce4ac78779e62be",
  ],
  [
    "20261121010000_perf_and_concurrency.sql",
    "3e6cc53246f8f04ea259454d85c2f160a56d80b53960db7b98cc77235ef9d22c",
  ],
  [
    "20261121020000_saas_primitives.sql",
    "1c937aac0eb39b9a319422aa4bbb92cfe25c6add3a32e2445c5e285b20eb1f06",
  ],
  [
    "20261121030000_drop_flecs_ordinals.sql",
    "37109f753e6c865ea55127870e1752b09fc9a4d33211fa3dcd17c4ff8ddb3486",
  ],
  [
    "20261122000000_entities_active_order_index.sql",
    "2197c83f83cd3982e47fcb5f0a24132150de327d8876979bfc04d6c08ddf4f4d",
  ],
  [
    "20261122000100_drop_redundant_indexes.sql",
    "f89fed5fb370d7c04e3f0966ddf7b6cc578196aa7deb6867e1510ada07e0a1b1",
  ],
  [
    "20261122010000_security_membership_provisioning.sql",
    "dd97297d8a1b6831d326be90100f58c9f6660f4f2fd2664cfc03fec1e7c253de",
  ],
  [
    "20261122020000_security_provisioning_hardening.sql",
    "7d3a0b357ce6fe5e78b1cbd972fd4bba41410c8167da518b94f83ad8c446d90e",
  ],
]);

export const sequences = new Set(["jarvis.entity_creation_ordinal"]);
export const functions = new Set([
  "jarvis.bump_stream_visibility",
  "jarvis.security_superuser_actors",
  "jarvis.security_membership_add",
  "jarvis.security_membership_remove",
]);
export const retiredTables = new Set([
  "jarvis.entity_identities",
  "jarvis.definition_ordinals",
]);
export const retiredColumns = new Map([
  ["jarvis.entities", new Set(["native_ordinal"])],
]);
export const retiredSequences = new Set([
  "jarvis.native_ordinal_seq",
  "jarvis.definition_ordinal_seq",
]);
export const retiredFunctions = new Set([
  "jarvis.record_entity_identity",
  "jarvis.check_entity_identity_unchanged",
]);
export const tableConstraints = new Set([
  "constraint",
  "primary",
  "unique",
  "check",
  "foreign",
  "exclude",
]);
export const reviewedSchemas = new Set(["jarvis"]);

const provisioner = "jarvis_provisioner";
export const reviewedRoles = [
  `CREATE ROLE ${provisioner} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT`,
];
export const reviewedPolicyChanges = [
  "ALTER POLICY membership_actor ON jarvis.memberships TO jarvis_runtime",
  "ALTER POLICY grant_actor ON jarvis.resource_grants TO jarvis_runtime",
];
export const reviewedCustomPolicies = [];
export const reviewedProvisionerGrants = [
  `GRANT USAGE ON SCHEMA jarvis TO ${provisioner}`,
  `GRANT SELECT, INSERT, DELETE ON jarvis.memberships TO ${provisioner}`,
  `GRANT SELECT, DELETE ON jarvis.resource_grants TO ${provisioner}`,
  `GRANT SELECT ON jarvis.entities TO ${provisioner}`,
  `GRANT SELECT ON jarvis.tags TO ${provisioner}`,
  `GRANT SELECT ON jarvis.components TO ${provisioner}`,
  `GRANT SELECT ON jarvis.edges TO ${provisioner}`,
  `GRANT SELECT ON jarvis.pair_values TO ${provisioner}`,
  `GRANT SELECT, INSERT, UPDATE ON jarvis.stream_heads TO ${provisioner}`,
  `GRANT EXECUTE ON FUNCTION jarvis.security_superuser_actors() TO ${provisioner}`,
];
const searchPath = "SET search_path = pg_catalog, jarvis, pg_temp";
export const reviewedFunctionDefinitions = {
  "jarvis.security_superuser_actors": {
    signature: "jarvis.security_superuser_actors()",
    header: `CREATE FUNCTION jarvis.security_superuser_actors() RETURNS SETOF uuid LANGUAGE sql STABLE ${searchPath} AS`,
  },
  "jarvis.security_membership_add": {
    signature: "jarvis.security_membership_add(uuid)",
    header: `CREATE FUNCTION jarvis.security_membership_add(p_actor uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER ${searchPath} AS`,
  },
  "jarvis.security_membership_remove": {
    signature: "jarvis.security_membership_remove(uuid)",
    headers: [
      `CREATE FUNCTION jarvis.security_membership_remove(p_actor uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER ${searchPath} AS`,
      `CREATE OR REPLACE FUNCTION jarvis.security_membership_remove(p_actor uuid) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER ${searchPath} AS`,
    ],
  },
};
export const definerFunctions = new Set([
  "jarvis.security_membership_add",
  "jarvis.security_membership_remove",
]);
export const reviewedFunctionAlterations = [
  "ALTER FUNCTION jarvis.security_membership_add(uuid) OWNER TO jarvis_provisioner",
  "ALTER FUNCTION jarvis.security_membership_remove(uuid) OWNER TO jarvis_provisioner",
  `ALTER FUNCTION jarvis.bump_stream_visibility() ${searchPath}`,
];
