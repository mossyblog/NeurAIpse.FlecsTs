/**
 * @intent Pin every applied core migration and enforce the RLS template on new tables and custom schemas.
 * @guards Edited pinned files, files sorting before a pinned one, missing
 * FORCE/ENABLE RLS, non-tenant policies and grants beyond the configured runtime role are rejected.
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createCoreMigrationInventory } from "../../lint/migration-inventory.mjs";
import {
  createMigrationInspector,
  historicalMigrationNames,
  inspectMigration,
  isApplicationRelation,
} from "../../lint/migration-schema.mjs";

const directory = new URL("../../migrations/", import.meta.url);
const actual = readdirSync(directory)
  .filter((file) => file.endsWith(".sql"))
  .sort();
assert.equal(actual.length, 1, "expected 1 checked-in core migration");

const historicalFiles = new Set(historicalMigrationNames);

assert.deepEqual(
  actual.filter((file) => !historicalFiles.has(file)),
  [],
  "unpinned migration files; pin the sha256 in lint/migration-inventory.mjs once applied",
);

for (const file of actual) {
  const sql = readFileSync(new URL(file, directory), "utf8");
  assert.deepEqual(inspectMigration(file, sql), [], file);

  if (historicalFiles.has(file)) {
    assert.ok(
      inspectMigration(
        file,
        sql + "\nCREATE TABLE flecs.documents (id uuid);",
      ).includes("historical migration bytes changed"),
    );
  }
}

assert.equal(isApplicationRelation("flecs.documents"), false);
assert.equal(isApplicationRelation("public.entities"), false);
assert.equal(isApplicationRelation("flecs.entities"), true);

const cases = [
  [
    "CREATE TABLE flecs.tags (tenant_id, entity_id, name) AS SELECT * FROM public.documents",
    /declare the reviewed table columns/,
  ],
  [
    "DO E'BEGIN CREATE TABLE flecs.links(id uuid); END'",
    /unsupported encoded SQL body/,
  ],
  ["CREATE TABLE flecs.documents (id uuid)", /unreviewed table/],
  ["CREATE TABLE flecs.links (source uuid, target uuid)", /unreviewed table/],
  ["CREATE TABLE public.entities (id uuid)", /unreviewed table/],
  ['CREATE TABLE "Flecs"."entities" (id uuid)', /unreviewed table/],
  ['CREATE TABLE "flecs.tags" (tenant_id uuid)', /unreviewed table/],
  ['CREATE TABLE flecs."CustomLinks" (id uuid)', /unreviewed table/],
  [
    "ALTER TABLE flecs.entities ADD COLUMN owner_id uuid",
    /unreviewed physical column/,
  ],
  [
    'ALTER TABLE "flecs"."entities" ADD COLUMN IF NOT EXISTS "DocumentId" uuid',
    /unreviewed physical column/,
  ],
  [
    "ALTER TABLE flecs.entities RENAME COLUMN id TO owner_id",
    /unreviewed physical column/,
  ],
  [
    "ALTER TABLE flecs.entities ADD name text, ADD COLUMN status_code text",
    /unreviewed physical column/,
  ],
  [
    "CREATE TABLE flecs.tags (tenant_id uuid, entity_id uuid REFERENCES public.records)",
    /unreviewed table/,
  ],
  ["CREATE TABLE flecs.tags (LIKE public.documents)", /inherit/],
  [
    "CREATE TABLE flecs.tags (tenant_id uuid) INHERITS (public.documents)",
    /inherit/,
  ],
  [
    "CREATE TABLE flecs.tags PARTITION OF public.documents FOR VALUES IN (1)",
    /declare the reviewed table columns/,
  ],
  [
    "ALTER TABLE flecs.tags INHERIT public.documents",
    /unsupported table alteration/,
  ],
  [
    "ALTER TABLE flecs.tags ATTACH PARTITION public.documents FOR VALUES IN (1)",
    /unsupported table alteration/,
  ],
  [
    "CREATE TABLE flecs.tags AS SELECT * FROM public.documents",
    /declare the reviewed table columns/,
  ],
  ["SELECT 1, 2 INTO flecs.new_link", /SELECT INTO/],
  [
    "CREATE OR REPLACE VIEW flecs.report AS SELECT * FROM flecs.entities",
    /unreviewed schema operation view/,
  ],
  [
    "CREATE MATERIALIZED VIEW flecs.report AS SELECT * FROM flecs.entities",
    /unreviewed schema operation view/,
  ],
  [
    "DO $$ BEGIN EXECUTE format('CREATE TABLE flecs.%I (id uuid)', 'secret'); END $$",
    /dynamic SQL/,
  ],
  [
    "DO $$ BEGIN CREATE TABLE flecs.links (source uuid, target uuid); END $$",
    /unreviewed table/,
  ],
  [
    "ALTER TABLE flecs.entities ADD COLUMN IF NOT EXISTS creation_ordinal bigint",
    null,
  ],
  ['ALTER TABLE "flecs"."entities" ALTER COLUMN "name" DROP DEFAULT', null],
  [
    "CREATE INDEX entities_by_parent ON flecs.entities (tenant_id, parent_id)",
    null,
  ],
  [
    "CREATE POLICY tenant ON flecs.components USING (tenant_id IS NOT NULL)",
    /canonical tenant policy/,
  ],
  [
    "-- CREATE TABLE flecs.documents (id uuid)\n/* comment /* nested */ */\nCOMMENT ON TABLE flecs.entities IS 'CREATE TABLE example'",
    null,
  ],
  ["DROP TABLE IF EXISTS flecs.legacy_items", /unreviewed table/],
  ["ALTER TABLE flecs.entities DROP COLUMN IF EXISTS legacy_col", /unreviewed physical column/],
  ["DROP SEQUENCE IF EXISTS flecs.legacy_seq", /unreviewed sequence/],
  ["DROP FUNCTION IF EXISTS flecs.legacy_fn()", /unreviewed function/],
  ["CREATE SEQUENCE flecs.legacy_seq", /unreviewed sequence/],
  [
    "CREATE FUNCTION flecs.legacy_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
    /unreviewed function/,
  ],
];

for (const [sql, expected] of cases) {
  const issues = inspectMigration("test.sql", `${sql};`);

  if (expected) {
    assert.ok(
      issues.some((issue) => expected.test(issue)),
      `${sql}: ${issues.join(", ")}`,
    );
  } else {
    assert.deepEqual(issues, [], sql);
  }
}

const canonicalPolicy = `CREATE POLICY tenant ON flecs.durable_events
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)`;
const tableSql = (...parts) =>
  [
    "CREATE TABLE flecs.durable_events (tenant_id uuid, event_id uuid, event_type text, payload jsonb, created_at timestamptz)",
    ...parts,
  ].join(";\n");
const enable = "ALTER TABLE flecs.durable_events ENABLE ROW LEVEL SECURITY";
const force = "ALTER TABLE flecs.durable_events FORCE ROW LEVEL SECURITY";
const grant = "GRANT SELECT, INSERT ON flecs.durable_events TO flecs_runtime";

const rlsCases = [
  ["test.sql", tableSql(enable, force, canonicalPolicy, grant), null],
  [
    "test.sql",
    tableSql(enable, canonicalPolicy, grant),
    /without FORCE ROW LEVEL SECURITY/,
  ],
  [
    "test.sql",
    tableSql(force, canonicalPolicy, grant),
    /without ENABLE ROW LEVEL SECURITY/,
  ],
  [
    "test.sql",
    tableSql(
      enable,
      force,
      "CREATE POLICY tenant ON flecs.durable_events USING (tenant_id IS NOT NULL)",
      grant,
    ),
    /canonical tenant policy/,
  ],
  [
    "test.sql",
    tableSql(
      enable,
      force,
      canonicalPolicy,
      "CREATE POLICY open ON flecs.durable_events USING (true)",
      grant,
    ),
    /canonical tenant policy/,
  ],
  [
    "test.sql",
    tableSql(enable, force, canonicalPolicy),
    /without a GRANT to flecs_runtime/,
  ],
  [
    "test.sql",
    tableSql(
      enable,
      force,
      canonicalPolicy,
      grant,
      "GRANT SELECT ON flecs.durable_events TO PUBLIC",
    ),
    /only grant to flecs_runtime/,
  ],
  [
    "test.sql",
    tableSql(
      enable,
      force,
      canonicalPolicy,
      grant,
      "GRANT SELECT ON flecs.durable_events TO flecs_runtime, other_role",
    ),
    /only grant to flecs_runtime/,
  ],
  [
    "000_early.sql",
    "SELECT 1",
    /sorts before the newest pinned/,
  ],
  [
    "001_early.sql",
    "SELECT 1",
    /sorts before the newest pinned/,
  ],
  ["002_future.sql", "SELECT 1", null],
  ["99999999999999_future.sql", "SELECT 1", null],
];

for (const [file, sql, expected] of rlsCases) {
  const issues = inspectMigration(file, sql + ";");

  if (expected) {
    assert.ok(
      issues.some((issue) => expected.test(issue)),
      `${file} ${sql}: ${issues.join(", ")}`,
    );
  } else {
    assert.deepEqual(issues, [], `${file} ${sql}`);
  }
}

const coreSql = readFileSync(new URL("001_flecs_core.sql", directory), "utf8");
const unpinnedInspector = createMigrationInspector({ historical: new Map() });

const mutated = (from, to) => {
  assert.ok(coreSql.includes(from), `fixture anchor missing: ${from}`);
  return coreSql.replace(from, () => to);
};

const addPath =
  "LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, flecs, pg_temp\nAS $$\nDECLARE";
const coreCases = [
  [coreSql, null],
  [
    mutated("NOLOGIN NOSUPERUSER", "LOGIN NOSUPERUSER"),
    /unreviewed role operation/,
  ],
  [mutated("NOBYPASSRLS", "BYPASSRLS"), /unreviewed role operation/],
  [mutated("NOINHERIT;", "INHERIT;"), /unreviewed role operation/],
  [
    `${coreSql}\nCREATE ROLE flecs_other NOLOGIN;`,
    /unreviewed role operation/,
  ],
  [
    `${coreSql}\nALTER ROLE flecs_runtime BYPASSRLS;`,
    /unreviewed role operation/,
  ],
  [
    `${coreSql}\nDROP ROLE flecs_provisioner;`,
    /unreviewed role operation/,
  ],
  [
    `${coreSql}\nGRANT flecs_provisioner TO flecs_runtime;`,
    /grants a role membership/,
  ],
  [
    `${coreSql}\nGRANT PUBLIC TO flecs_provisioner;`,
    /grants a role membership/,
  ],
  [
    `${coreSql}\nGRANT UPDATE ON flecs.memberships TO flecs_provisioner;`,
    /only grant to flecs_runtime/,
  ],
  [
    `${coreSql}\nGRANT SELECT ON flecs.features TO flecs_provisioner;`,
    /only grant to flecs_runtime/,
  ],
  [
    `${coreSql}\nGRANT SELECT, INSERT, DELETE ON flecs.resource_grants TO flecs_provisioner;`,
    /only grant to flecs_runtime/,
  ],
  [
    mutated(
      "GRANT SELECT, INSERT, DELETE ON flecs.memberships TO flecs_provisioner;",
      "GRANT ALL ON flecs.memberships TO flecs_provisioner;",
    ),
    /only grant to flecs_runtime/,
  ],
  [
    `${coreSql}\nGRANT CREATE ON SCHEMA flecs TO flecs_provisioner;`,
    /only grant to flecs_runtime/,
  ],
  [
    `${coreSql}\nGRANT EXECUTE ON FUNCTION flecs.security_membership_add(uuid) TO PUBLIC;`,
    /only grant to flecs_runtime/,
  ],
  [
    `${coreSql}\nGRANT EXECUTE ON FUNCTION flecs.security_membership_add(uuid) TO flecs_provisioner;`,
    /only grant to flecs_runtime/,
  ],
  [
    mutated(
      addPath,
      addPath.replace("pg_catalog, flecs, pg_temp", "pg_catalog, flecs"),
    ),
    /reviewed header exactly/,
  ],
  [
    mutated(
      addPath,
      addPath.replace(
        "pg_catalog, flecs, pg_temp",
        "pg_catalog, flecs, public",
      ),
    ),
    /reviewed header exactly/,
  ],
  [
    mutated(
      addPath,
      addPath.replace(
        "pg_catalog, flecs, pg_temp",
        "pg_temp, pg_catalog, flecs",
      ),
    ),
    /reviewed header exactly/,
  ],
  [
    mutated(
      addPath,
      addPath.replace("SET search_path = pg_catalog, flecs, pg_temp\n", "\n"),
    ),
    /reviewed header exactly/,
  ],
  [
    mutated(addPath, addPath.replace("SECURITY DEFINER ", "")),
    /reviewed header exactly/,
  ],
  [
    mutated(
      "LANGUAGE sql STABLE SET search_path",
      "LANGUAGE sql STABLE SECURITY DEFINER SET search_path",
    ),
    /reviewed header exactly/,
  ],
  [
    mutated(
      "CREATE FUNCTION flecs.security_membership_add(p_actor uuid)",
      "CREATE OR REPLACE FUNCTION flecs.security_membership_add(p_actor uuid)",
    ),
    /reviewed header exactly/,
  ],
  [
    `${coreSql}\nCREATE FUNCTION flecs.bump_stream_visibility() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, flecs, pg_temp AS $$ BEGIN RETURN NULL; END $$;`,
    /SECURITY DEFINER is reviewed only/,
  ],
  [
    `${coreSql}\nALTER FUNCTION flecs.security_superuser_actors() SECURITY DEFINER;`,
    /SECURITY DEFINER is reviewed only|alters unreviewed function/,
  ],
  [
    mutated(
      "ALTER FUNCTION flecs.security_membership_add(uuid) OWNER TO flecs_provisioner",
      "ALTER FUNCTION flecs.security_membership_add(uuid) OWNER TO postgres",
    ),
    /alters unreviewed function/,
  ],
  [
    `${coreSql}\nALTER FUNCTION flecs.bump_stream_visibility() SET search_path = public;`,
    /alters unreviewed function/,
  ],
  [
    mutated(
      "REVOKE ALL ON FUNCTION flecs.security_membership_add(uuid) FROM PUBLIC;\n",
      "",
    ),
    /needs the statement: REVOKE ALL ON FUNCTION flecs.security_membership_add/,
  ],
  [
    mutated(
      "REVOKE ALL ON FUNCTION flecs.security_membership_remove(uuid) FROM PUBLIC;\n",
      "",
    ),
    /needs the statement: REVOKE ALL ON FUNCTION flecs.security_membership_remove/,
  ],
  [
    mutated(
      "GRANT EXECUTE ON FUNCTION flecs.security_membership_remove(uuid) TO flecs_runtime;\n",
      "",
    ),
    /needs the statement: GRANT EXECUTE ON FUNCTION flecs.security_membership_remove/,
  ],
  [
    `${coreSql}\nALTER POLICY tenant ON flecs.entities USING (true);`,
    /outside the reviewed statement/,
  ],
  [
    `${coreSql}\nALTER POLICY membership_actor ON flecs.memberships TO PUBLIC;`,
    /outside the reviewed statement/,
  ],
  [
    `${coreSql}\nALTER POLICY grant_actor ON flecs.resource_grants TO PUBLIC;`,
    /outside the reviewed statement/,
  ],
  [
    `${coreSql}\nDROP POLICY tenant ON flecs.entities;`,
    /outside the reviewed statement/,
  ],
  [
    `${coreSql}\nCREATE POLICY open ON flecs.memberships USING (true);`,
    /canonical tenant policy/,
  ],
  [
    mutated("DELETE FROM flecs.memberships", "DELETE FROM memberships"),
    /schema-qualify every relation/,
  ],
  [
    mutated("DELETE FROM flecs.resource_grants", "DELETE FROM resource_grants"),
    /schema-qualify every relation/,
  ],
  [
    mutated("INSERT INTO flecs.memberships", "INSERT INTO memberships"),
    /schema-qualify every relation/,
  ],
  [
    mutated("JOIN flecs.tags AS role_tag", "JOIN tags AS role_tag"),
    /schema-qualify every relation/,
  ],
  [
    mutated("FROM flecs.entities AS root", "FROM entities AS root"),
    /schema-qualify every relation/,
  ],
  [
    mutated(
      "  -- An existing membership is never changed",
      "  SET LOCAL ROLE postgres;\n  -- An existing membership is never changed",
    ),
    /may not change settings or the role/,
  ],
  [
    mutated(
      "  DELETE FROM flecs.memberships WHERE tenant_id = v_tenant AND actor_id = p_actor;",
      "  EXECUTE 'DELETE FROM flecs.memberships';",
    ),
    /dynamic SQL/,
  ],
  [
    `${coreSql}\nCREATE VIEW flecs.security_members AS SELECT * FROM flecs.memberships;`,
    /unreviewed schema operation view/,
  ],
];

for (const [sql, expected] of coreCases) {
  const issues = unpinnedInspector.inspectMigration("001_flecs_core.sql", sql);
  const label = expected ? String(expected) : "the baseline migration";

  if (expected) {
    assert.ok(
      issues.some((issue) => expected.test(issue)),
      `${label}: ${issues.join(" | ") || "no diagnostics"}`,
    );
  } else {
    assert.deepEqual(issues, [], label);
  }
}

for (const file of historicalFiles) {
  const sql = readFileSync(new URL(file, directory), "utf8");
  const issues = inspectMigration(file, `${sql}\n-- edited`);
  assert.ok(
    issues.includes("historical migration bytes changed") &&
      issues.some((issue) => /forward migration/.test(issue)),
    `${file} edit must be rejected with forward-migration guidance`,
  );
}

const acmeInventory = createCoreMigrationInventory({
  schema: "acme",
  runtimeRole: "acme_runtime",
  provisionerRole: "acme_provisioner",
});
assert.equal(acmeInventory.tables.has("acme.entities"), true);
assert.equal(acmeInventory.sequences.has("acme.entity_creation_ordinal"), true);
assert.equal(acmeInventory.functions.has("acme.security_membership_add"), true);
assert.equal(acmeInventory.retiredTables.size, 0);

const acmeInspector = createMigrationInspector({
  schema: "acme",
  runtimeRole: "acme_runtime",
  provisionerRole: "acme_provisioner",
});
assert.equal(acmeInspector.isApplicationRelation("acme.entities"), true);
assert.equal(acmeInspector.isApplicationRelation("flecs.entities"), false);
assert.deepEqual(acmeInspector.historicalMigrationNames, []);

const acmeCoreSql = coreSql
  .replace(/\bflecs_runtime\b/g, "acme_runtime")
  .replace(/\bflecs_provisioner\b/g, "acme_provisioner")
  .replace(/'flecs\.tenant_id'/g, "'acme.tenant_id'")
  .replace(/'flecs\.actor_id'/g, "'acme.actor_id'")
  .replace(/\bflecs\b/g, "acme");

assert.deepEqual(
  acmeInspector.inspectMigration("001_acme_core.sql", acmeCoreSql),
  [],
  "custom schema acme core migration should pass inspection",
);

const acmeCases = [
  [
    "CREATE TABLE flecs.durable_events (tenant_id uuid, event_id uuid, event_type text, payload jsonb, created_at timestamptz)",
    /unreviewed table/,
  ],
  [
    [
      "CREATE TABLE acme.durable_events (tenant_id uuid, event_id uuid, event_type text, payload jsonb, created_at timestamptz)",
      "ALTER TABLE acme.durable_events ENABLE ROW LEVEL SECURITY",
      "ALTER TABLE acme.durable_events FORCE ROW LEVEL SECURITY",
      "CREATE POLICY tenant ON acme.durable_events USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid) WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)",
      "GRANT SELECT, INSERT ON acme.durable_events TO acme_runtime",
    ].join(";\n"),
    /canonical tenant policy/,
  ],
  [
    [
      "CREATE TABLE acme.durable_events (tenant_id uuid, event_id uuid, event_type text, payload jsonb, created_at timestamptz)",
      "ALTER TABLE acme.durable_events ENABLE ROW LEVEL SECURITY",
      "ALTER TABLE acme.durable_events FORCE ROW LEVEL SECURITY",
      "CREATE POLICY tenant ON acme.durable_events USING (tenant_id = nullif(current_setting('acme.tenant_id', true), '')::uuid) WITH CHECK (tenant_id = nullif(current_setting('acme.tenant_id', true), '')::uuid)",
      "GRANT SELECT, INSERT ON acme.durable_events TO flecs_runtime",
    ].join(";\n"),
    /only grant to acme_runtime/,
  ],
];

for (const [sql, expected] of acmeCases) {
  const issues = acmeInspector.inspectMigration("002_acme.sql", `${sql};`);
  assert.ok(
    issues.some((issue) => expected.test(issue)),
    `acme case ${sql}: ${issues.join(" | ") || "no diagnostics"}`,
  );
}

const customRevokeInspector = createMigrationInspector({
  schema: "acme",
  runtimeRole: "acme_runtime",
  provisionerRole: "acme_provisioner",
  revokeRoles: "PUBLIC, app_readonly",
});
assert.deepEqual(
  customRevokeInspector.inspectMigration(
    "001_acme_core.sql",
    acmeCoreSql.replace(/FROM PUBLIC;/g, "FROM PUBLIC, app_readonly;"),
  ),
  [],
  "custom revokeRoles migration should pass inspection",
);
assert.ok(
  customRevokeInspector
    .inspectMigration("001_acme_core.sql", acmeCoreSql)
    .some((issue) =>
      /needs the statement: REVOKE ALL ON FUNCTION acme\.security_superuser_actors\(\) FROM PUBLIC, app_readonly/.test(
        issue,
      ),
    ),
  "custom revokeRoles must reject missing configured revoke role",
);

console.log(
  `${cases.length + rlsCases.length + coreCases.length + acmeCases.length + 2} migration lint controls passed (${actual.length} checked-in migration pinned)`,
);
