/**
 * @intent Pin every applied core migration and enforce the RLS template on new tables.
 * @guards Edited pinned files, files sorting before a pinned one, missing
 * FORCE/ENABLE RLS, non-tenant policies and grants beyond jarvis_runtime are rejected.
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import {
  historicalMigrationNames,
  inspectMigration,
  isApplicationRelation,
} from "../../lint/migration-schema.mjs";

const directory = new URL("../../migrations/", import.meta.url);
const actual = readdirSync(directory)
  .filter((file) => file.endsWith(".sql"))
  .sort();
assert.equal(actual.length, 18, "expected 18 checked-in core migrations");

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
        sql + "\nCREATE TABLE jarvis.invoice (id uuid);",
      ).includes("historical migration bytes changed"),
    );
  }
}

assert.equal(isApplicationRelation("jarvis.entity_identities"), false);
assert.equal(isApplicationRelation("jarvis.definition_ordinals"), false);
assert.equal(isApplicationRelation("jarvis.entities"), true);

const cases = [
  [
    "CREATE TABLE jarvis.tags (tenant_id, entity_id, name) AS SELECT * FROM public.invoice",
    /declare the reviewed table columns/,
  ],
  [
    "DO E'BEGIN CREATE TABLE jarvis.links(id uuid); END'",
    /unsupported encoded SQL body/,
  ],
  ["CREATE TABLE jarvis.invoice (id uuid)", /unreviewed table/],
  ["CREATE TABLE jarvis.links (source uuid, target uuid)", /unreviewed table/],
  ["CREATE TABLE public.entities (id uuid)", /unreviewed table/],
  ['CREATE TABLE "Jarvis"."entities" (id uuid)', /unreviewed table/],
  ['CREATE TABLE "jarvis.tags" (tenant_id uuid)', /unreviewed table/],
  ['CREATE TABLE jarvis."ProfileLinks" (id uuid)', /unreviewed table/],
  [
    "ALTER TABLE jarvis.entities ADD COLUMN customer_id uuid",
    /unreviewed physical column/,
  ],
  [
    'ALTER TABLE "jarvis"."entities" ADD COLUMN IF NOT EXISTS "InvoiceId" uuid',
    /unreviewed physical column/,
  ],
  [
    "ALTER TABLE jarvis.entities RENAME COLUMN id TO customer_id",
    /unreviewed physical column/,
  ],
  [
    "ALTER TABLE jarvis.entities ADD name text, ADD COLUMN billing_status text",
    /unreviewed physical column/,
  ],
  [
    "CREATE TABLE jarvis.tags (tenant_id uuid, entity_id uuid REFERENCES public.customer)",
    /unreviewed table/,
  ],
  ["CREATE TABLE jarvis.tags (LIKE public.invoice)", /inherit/],
  [
    "CREATE TABLE jarvis.tags (tenant_id uuid) INHERITS (public.invoice)",
    /inherit/,
  ],
  [
    "CREATE TABLE jarvis.tags PARTITION OF public.invoice FOR VALUES IN (1)",
    /declare the reviewed table columns/,
  ],
  [
    "ALTER TABLE jarvis.tags INHERIT public.invoice",
    /unsupported table alteration/,
  ],
  [
    "ALTER TABLE jarvis.tags ATTACH PARTITION public.invoice FOR VALUES IN (1)",
    /unsupported table alteration/,
  ],
  [
    "CREATE TABLE jarvis.tags AS SELECT * FROM public.invoice",
    /declare the reviewed table columns/,
  ],
  ["SELECT 1, 2 INTO jarvis.new_link", /SELECT INTO/],
  [
    "CREATE OR REPLACE VIEW jarvis.report AS SELECT * FROM jarvis.entities",
    /unreviewed schema operation view/,
  ],
  [
    "CREATE MATERIALIZED VIEW jarvis.report AS SELECT * FROM jarvis.entities",
    /unreviewed schema operation view/,
  ],
  [
    "DO $$ BEGIN EXECUTE format('CREATE TABLE jarvis.%I (id uuid)', 'secret'); END $$",
    /dynamic SQL/,
  ],
  [
    "DO $$ BEGIN CREATE TABLE jarvis.links (source uuid, target uuid); END $$",
    /unreviewed table/,
  ],
  [
    "ALTER TABLE jarvis.entities ADD COLUMN IF NOT EXISTS creation_ordinal bigint",
    null,
  ],
  ['ALTER TABLE "jarvis"."entities" ALTER COLUMN "name" DROP DEFAULT', null],
  [
    "CREATE INDEX entities_by_parent ON jarvis.entities (tenant_id, parent_id)",
    null,
  ],
  [
    "CREATE POLICY tenant ON jarvis.components USING (tenant_id IS NOT NULL)",
    /canonical tenant policy/,
  ],
  [
    "-- CREATE TABLE jarvis.invoice (id uuid)\n/* comment /* nested */ */\nCOMMENT ON TABLE jarvis.entities IS 'CREATE TABLE example'",
    null,
  ],
  ["DROP TRIGGER IF EXISTS record_entity_identity ON jarvis.entities", null],
  [
    "DROP TRIGGER IF EXISTS check_entity_identity_unchanged ON jarvis.entities",
    null,
  ],
  ["DROP FUNCTION IF EXISTS jarvis.record_entity_identity()", null],
  ["DROP FUNCTION IF EXISTS jarvis.check_entity_identity_unchanged()", null],
  ["DROP TABLE IF EXISTS jarvis.entity_identities", null],
  ["DROP TABLE IF EXISTS jarvis.definition_ordinals", null],
  ["ALTER TABLE jarvis.entities DROP COLUMN IF EXISTS native_ordinal", null],
  ["DROP SEQUENCE IF EXISTS jarvis.native_ordinal_seq", null],
  ["DROP SEQUENCE IF EXISTS jarvis.definition_ordinal_seq", null],
  [
    "CREATE TABLE jarvis.entity_identities (tenant_id uuid, id uuid)",
    /unreviewed table/,
  ],
  [
    "CREATE TABLE jarvis.definition_ordinals (tenant_id uuid, name text)",
    /unreviewed table/,
  ],
  [
    "ALTER TABLE jarvis.entities ADD COLUMN native_ordinal bigint",
    /unreviewed physical column/,
  ],
  [
    "ALTER TABLE jarvis.entities ADD COLUMN IF NOT EXISTS native_ordinal bigint",
    /unreviewed physical column/,
  ],
  ["CREATE SEQUENCE jarvis.native_ordinal_seq", /unreviewed sequence/],
  ["CREATE SEQUENCE jarvis.definition_ordinal_seq", /unreviewed sequence/],
  [
    "CREATE FUNCTION jarvis.record_entity_identity() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
    /unreviewed function/,
  ],
  [
    "CREATE FUNCTION jarvis.check_entity_identity_unchanged() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
    /unreviewed function/,
  ],
];

const canonicalPolicy = `CREATE POLICY tenant ON jarvis.durable_events
  USING (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid)`;
const tableSql = (...parts) =>
  [
    "CREATE TABLE jarvis.durable_events (tenant_id uuid, event_id uuid, event_type text, payload jsonb, created_at timestamptz)",
    ...parts,
  ].join(";\n");
const enable = "ALTER TABLE jarvis.durable_events ENABLE ROW LEVEL SECURITY";
const force = "ALTER TABLE jarvis.durable_events FORCE ROW LEVEL SECURITY";
const grant = "GRANT SELECT, INSERT ON jarvis.durable_events TO jarvis_runtime";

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
      "CREATE POLICY tenant ON jarvis.durable_events USING (tenant_id IS NOT NULL)",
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
      "CREATE POLICY open ON jarvis.durable_events USING (true)",
      grant,
    ),
    /canonical tenant policy/,
  ],
  [
    "test.sql",
    tableSql(enable, force, canonicalPolicy),
    /without a GRANT to jarvis_runtime/,
  ],
  [
    "test.sql",
    tableSql(
      enable,
      force,
      canonicalPolicy,
      grant,
      "GRANT SELECT ON jarvis.durable_events TO anon",
    ),
    /only grant to jarvis_runtime/,
  ],
  [
    "test.sql",
    tableSql(
      enable,
      force,
      canonicalPolicy,
      grant,
      "GRANT SELECT ON jarvis.durable_events TO jarvis_runtime, authenticated",
    ),
    /only grant to jarvis_runtime/,
  ],
  [
    "20261121000150_late_insert.sql",
    "SELECT 1",
    /sorts before the newest pinned/,
  ],
  ["005_new.sql", "SELECT 1", /sorts before the newest pinned/],
  ["99999999999999_future.sql", "SELECT 1", null],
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

const provisioning = readFileSync(
  new URL("20261122010000_security_membership_provisioning.sql", directory),
  "utf8",
);

const mutated = (from, to) => {
  assert.ok(provisioning.includes(from), `fixture anchor missing: ${from}`);
  return provisioning.replace(from, () => to);
};

const addPath =
  "LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, jarvis, pg_temp\nAS $$\nDECLARE";
const provisioningCases = [
  [provisioning, null],
  [
    mutated("NOLOGIN NOSUPERUSER", "LOGIN NOSUPERUSER"),
    /unreviewed role operation/,
  ],
  [mutated("NOBYPASSRLS", "BYPASSRLS"), /unreviewed role operation/],
  [mutated("NOINHERIT;", "INHERIT;"), /unreviewed role operation/],
  [
    `${provisioning}\nCREATE ROLE jarvis_other NOLOGIN;`,
    /unreviewed role operation/,
  ],
  [
    `${provisioning}\nALTER ROLE jarvis_runtime BYPASSRLS;`,
    /unreviewed role operation/,
  ],
  [
    `${provisioning}\nDROP ROLE jarvis_provisioner;`,
    /unreviewed role operation/,
  ],
  [
    `${provisioning}\nGRANT jarvis_provisioner TO jarvis_runtime;`,
    /grants a role membership/,
  ],
  [
    `${provisioning}\nGRANT anon TO jarvis_provisioner;`,
    /grants a role membership/,
  ],
  [
    `${provisioning}\nGRANT UPDATE ON jarvis.memberships TO jarvis_provisioner;`,
    /only grant to jarvis_runtime/,
  ],
  [
    `${provisioning}\nGRANT SELECT ON jarvis.features TO jarvis_provisioner;`,
    /only grant to jarvis_runtime/,
  ],
  [
    `${provisioning}\nGRANT SELECT ON jarvis.resource_grants TO jarvis_provisioner;`,
    /only grant to jarvis_runtime/,
  ],
  [
    mutated(
      "GRANT SELECT, INSERT, DELETE ON jarvis.memberships",
      "GRANT ALL ON jarvis.memberships",
    ),
    /only grant to jarvis_runtime/,
  ],
  [
    `${provisioning}\nGRANT CREATE ON SCHEMA jarvis TO jarvis_provisioner;`,
    /only grant to jarvis_runtime/,
  ],
  [
    `${provisioning}\nGRANT EXECUTE ON FUNCTION jarvis.security_membership_add(uuid) TO PUBLIC;`,
    /only grant to jarvis_runtime/,
  ],
  [
    `${provisioning}\nGRANT EXECUTE ON FUNCTION jarvis.security_membership_add(uuid) TO anon;`,
    /only grant to jarvis_runtime/,
  ],
  [
    `${provisioning}\nGRANT EXECUTE ON FUNCTION jarvis.security_membership_remove(uuid) TO authenticated;`,
    /only grant to jarvis_runtime/,
  ],
  [
    `${provisioning}\nGRANT EXECUTE ON FUNCTION jarvis.security_membership_add(uuid) TO jarvis_provisioner;`,
    /only grant to jarvis_runtime/,
  ],
  [
    mutated(
      addPath,
      addPath.replace("pg_catalog, jarvis, pg_temp", "pg_catalog, jarvis"),
    ),
    /reviewed header exactly/,
  ],
  [
    mutated(
      addPath,
      addPath.replace(
        "pg_catalog, jarvis, pg_temp",
        "pg_catalog, jarvis, public",
      ),
    ),
    /reviewed header exactly/,
  ],
  [
    mutated(
      addPath,
      addPath.replace(
        "pg_catalog, jarvis, pg_temp",
        "pg_temp, pg_catalog, jarvis",
      ),
    ),
    /reviewed header exactly/,
  ],
  [
    mutated(
      addPath,
      addPath.replace("SET search_path = pg_catalog, jarvis, pg_temp\n", "\n"),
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
      "CREATE FUNCTION jarvis.security_membership_add(p_actor uuid)",
      "CREATE OR REPLACE FUNCTION jarvis.security_membership_add(p_actor uuid)",
    ),
    /reviewed header exactly/,
  ],
  [
    `${provisioning}\nCREATE FUNCTION jarvis.record_entity_identity() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, jarvis, pg_temp AS $$ BEGIN RETURN NEW; END $$;`,
    /SECURITY DEFINER is reviewed only/,
  ],
  [
    `${provisioning}\nCREATE FUNCTION jarvis.bump_stream_visibility() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, jarvis, pg_temp AS $$ BEGIN RETURN NULL; END $$;`,
    /SECURITY DEFINER is reviewed only/,
  ],
  [
    `${provisioning}\nALTER FUNCTION jarvis.security_superuser_actors() SECURITY DEFINER;`,
    /SECURITY DEFINER is reviewed only|alters unreviewed function/,
  ],
  [
    mutated(
      "ALTER FUNCTION jarvis.security_membership_add(uuid) OWNER TO jarvis_provisioner",
      "ALTER FUNCTION jarvis.security_membership_add(uuid) OWNER TO postgres",
    ),
    /alters unreviewed function/,
  ],
  [
    mutated(
      "ALTER FUNCTION jarvis.bump_stream_visibility() SET search_path = pg_catalog, jarvis, pg_temp",
      "ALTER FUNCTION jarvis.bump_stream_visibility() SET search_path = public",
    ),
    /alters unreviewed function/,
  ],
  [
    mutated(
      "REVOKE ALL ON FUNCTION jarvis.security_membership_add(uuid) FROM PUBLIC, anon, authenticated;",
      "REVOKE ALL ON FUNCTION jarvis.security_membership_add(uuid) FROM PUBLIC;",
    ),
    /needs the statement: REVOKE ALL ON FUNCTION jarvis.security_membership_add/,
  ],
  [
    mutated(
      "GRANT EXECUTE ON FUNCTION jarvis.security_membership_remove(uuid) TO jarvis_runtime;\n",
      "",
    ),
    /needs the statement: GRANT EXECUTE ON FUNCTION jarvis.security_membership_remove/,
  ],
  [
    `${provisioning}\nALTER POLICY tenant ON jarvis.entities USING (true);`,
    /outside the reviewed statement/,
  ],
  [
    `${provisioning}\nALTER POLICY membership_actor ON jarvis.memberships TO PUBLIC;`,
    /outside the reviewed statement/,
  ],
  [
    `${provisioning}\nDROP POLICY tenant ON jarvis.entities;`,
    /outside the reviewed statement/,
  ],
  [
    `${provisioning}\nCREATE POLICY open ON jarvis.memberships USING (true);`,
    /canonical tenant policy/,
  ],
  [
    mutated("DELETE FROM jarvis.memberships", "DELETE FROM memberships"),
    /schema-qualify every relation/,
  ],
  [
    mutated("INSERT INTO jarvis.memberships", "INSERT INTO memberships"),
    /schema-qualify every relation/,
  ],
  [
    mutated("JOIN jarvis.tags AS role_tag", "JOIN tags AS role_tag"),
    /schema-qualify every relation/,
  ],
  [
    mutated("FROM jarvis.entities AS root", "FROM entities AS root"),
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
      "  DELETE FROM jarvis.memberships WHERE tenant_id = v_tenant AND actor_id = p_actor;",
      "  EXECUTE 'DELETE FROM jarvis.memberships';",
    ),
    /dynamic SQL/,
  ],
  [
    `${provisioning}\nCREATE VIEW jarvis.security_members AS SELECT * FROM jarvis.memberships;`,
    /unreviewed schema operation view/,
  ],
];

const hardening = readFileSync(
  new URL("20261122020000_security_provisioning_hardening.sql", directory),
  "utf8",
);

const mutatedHardening = (from, to) => {
  assert.ok(
    hardening.includes(from),
    `hardening fixture anchor missing: ${from}`,
  );
  return hardening.replace(from, () => to);
};

const hardeningCases = [
  [hardening, null],
  [
    mutatedHardening(
      "GRANT SELECT, DELETE ON jarvis.resource_grants TO jarvis_provisioner;",
      "GRANT SELECT, INSERT, DELETE ON jarvis.resource_grants TO jarvis_provisioner;",
    ),
    /only grant to jarvis_runtime/,
  ],
  [
    mutatedHardening(
      "ALTER POLICY grant_actor ON jarvis.resource_grants TO jarvis_runtime;",
      "ALTER POLICY grant_actor ON jarvis.resource_grants TO PUBLIC;",
    ),
    /outside the reviewed statement/,
  ],
  [
    mutatedHardening(
      "DELETE FROM jarvis.resource_grants",
      "DELETE FROM resource_grants",
    ),
    /schema-qualify every relation/,
  ],
  [
    mutatedHardening(
      "SET search_path = pg_catalog, jarvis, pg_temp",
      "SET search_path = pg_catalog, jarvis",
    ),
    /reviewed header exactly/,
  ],
  [
    mutatedHardening(
      "REVOKE ALL ON FUNCTION jarvis.security_membership_remove(uuid) FROM PUBLIC, anon, authenticated;\n",
      "",
    ),
    /needs the statement: REVOKE ALL ON FUNCTION jarvis.security_membership_remove/,
  ],
];

for (const [sql, expected] of [...provisioningCases, ...hardeningCases]) {
  const issues = inspectMigration("test.sql", sql);
  const label = expected ? String(expected) : "the real migration";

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

console.log(
  `${cases.length + rlsCases.length + provisioningCases.length + hardeningCases.length} migration lint controls passed (${actual.length} checked-in migrations pinned)`,
);
