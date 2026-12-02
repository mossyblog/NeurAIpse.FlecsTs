import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { after, test } from "node:test";
import { Client, Pool } from "pg";
import type { PoolClient } from "pg";
import { PostgresAdapter } from "../src/postgres/adapter";
import { AccessError, defineSlice } from "../src";
import type { VerifiedTenantContext } from "../src/contracts/context";
import type {
  PolicyStorage,
  StorageCommandOptions,
  StorageTransaction,
} from "../src/ecs/storage";
import { securityVocabulary } from "../src/vocabulary/security";
import { createPostgresTestEngine } from "../src/testing/postgres";
import {
  probePermission,
  provisioningApi,
  provisioningFeature,
  provisioningSlice,
  runHolderScenario,
  runRoleVariants,
  runStagedScenario,
  scenarioNames,
} from "./membership-provisioning-fixture";
import { seedTree } from "./security-tree-fixture";
import type { RawSubject } from "./security-tree-fixture";
import { seedTenant } from "./tenant-fixture";

const runtimeUrl = process.env.FLECS_RUNTIME_URL;
const adminUrl = process.env.FLECS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "FLECS_RUNTIME_URL and FLECS_ADMIN_URL are required; integration tests never skip",
  );
}

const admin = new Pool({ connectionString: adminUrl, max: 4 });
const runtime = new Pool({ connectionString: runtimeUrl, max: 4 });

after(async () => {
  await runtime.end();
  await admin.end();
});

const refused = { code: "FS001" } as const;

/** Run `work` as the non-owner runtime role inside one transaction bound to a tenant and an actor; it rolls back unless told to commit. */
async function asRuntime<T>(
  tenant: string | undefined,
  actor: string | undefined,
  work: (client: PoolClient) => Promise<T>,
  commit = false,
): Promise<T> {
  const client = await runtime.connect();

  try {
    await client.query("BEGIN");

    if (tenant !== undefined) {
      await client.query("SELECT set_config('flecs.tenant_id',$1,true)", [
        tenant,
      ]);
    }

    if (actor !== undefined) {
      await client.query("SELECT set_config('flecs.actor_id',$1,true)", [
        actor,
      ]);
    }

    const result = await work(client);
    await client.query(commit ? "COMMIT" : "ROLLBACK");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

const call = (client: PoolClient, fn: string, actor: string) =>
  client.query<{ changed: boolean }>(
    `SELECT flecs.${fn}($1::uuid) AS changed`,
    [actor],
  );

const active = '"active"';
const holderOf = (actor: string): RawSubject => ({ actor, state: active });

async function members(tenant: string): Promise<Map<string, string[]>> {
  const { rows } = await admin.query<{
    actor_id: string;
    permissions: string[];
  }>("SELECT actor_id, permissions FROM flecs.memberships WHERE tenant_id=$1", [
    tenant,
  ]);
  return new Map(rows.map((row) => [row.actor_id, row.permissions]));
}

/**
 * @intent Direct INSERT, UPDATE and DELETE on memberships, features and resource_grants still fail for the runtime role (permission denied), TRUNCATE too, and the runtime role cannot become the provisioner.
 * @guards Defence in depth (D-3): the existing least-privilege matrix is unchanged by the provisioning migration, and the new role is not reachable by SET ROLE or membership from runtime or PUBLIC.
 */
void test("the runtime role still cannot write policy tables or become the provisioner", async () => {
  const { tenant, actor } = await seedTenant(admin, {
    permissions: ["x"],
    features: ["f"],
  });

  await asRuntime(tenant, actor, async (client) => {
    for (const sql of [
      "INSERT INTO flecs.memberships VALUES (current_setting('flecs.tenant_id')::uuid, gen_random_uuid(), '{}')",
      "UPDATE flecs.memberships SET permissions='{}'",
      "DELETE FROM flecs.memberships",
      "INSERT INTO flecs.features VALUES (current_setting('flecs.tenant_id')::uuid, 'g', true)",
      "UPDATE flecs.features SET enabled=false",
      "DELETE FROM flecs.features",
      "INSERT INTO flecs.resource_grants VALUES (current_setting('flecs.tenant_id')::uuid, gen_random_uuid(), gen_random_uuid(), 'p')",
      "UPDATE flecs.resource_grants SET permission='q'",
      "DELETE FROM flecs.resource_grants",
      "TRUNCATE flecs.memberships",
    ]) {
      await client.query("SAVEPOINT attempt");
      await assert.rejects(
        client.query(sql),
        (error: unknown) => (error as { code?: string }).code === "42501",
        sql,
      );
      await client.query("ROLLBACK TO SAVEPOINT attempt");
    }

    await assert.rejects(
      client.query("SET ROLE flecs_provisioner"),
      (error: unknown) => (error as { code?: string }).code === "42501",
    );
  });

  const { rows } = await admin.query<Record<string, boolean | number>>(
    `SELECT r.rolcanlogin, r.rolsuper, r.rolbypassrls, r.rolinherit,
            (SELECT count(*)::int FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) AS links
     FROM pg_roles r WHERE r.rolname='flecs_provisioner'`,
  );
  assert.deepEqual(rows[0], {
    rolcanlogin: false,
    rolsuper: false,
    rolbypassrls: false,
    rolinherit: false,
    links: 0,
  });
});

/**
 * @intent The provisioner holds exactly the reviewed table privileges (memberships SELECT, INSERT and DELETE; resource_grants SELECT and DELETE; SELECT on the five entity tables; SELECT, INSERT and UPDATE on stream_heads; nothing on features, receipts or the rest), and the runtime role gained none.
 * @guards Least privilege of the definer owner: a function body bug or a hijack can do no more than this set allows; a widened grant fails here as well as in the migration lint.
 */
void test("the provisioner's privileges are exactly the reviewed set", async () => {
  const privileges = [
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
  ];
  const expected = new Map<string, readonly string[]>([
    ["memberships", ["SELECT", "INSERT", "DELETE"]],
    ["resource_grants", ["SELECT", "DELETE"]],
    ["entities", ["SELECT"]],
    ["tags", ["SELECT"]],
    ["components", ["SELECT"]],
    ["edges", ["SELECT"]],
    ["pair_values", ["SELECT"]],
    ["stream_heads", ["SELECT", "INSERT", "UPDATE"]],
  ]);
  const { rows: tables } = await admin.query<{ relname: string }>(
    "SELECT relname FROM pg_class WHERE relnamespace='flecs'::regnamespace AND relkind='r' ORDER BY relname",
  );
  assert.ok(tables.length >= 12);

  for (const { relname } of tables) {
    const actual: string[] = [];

    for (const privilege of privileges) {
      const { rows } = await admin.query<{ held: boolean }>(
        "SELECT has_table_privilege('flecs_provisioner', $1, $2) AS held",
        [`flecs.${relname}`, privilege],
      );

      if (rows[0]?.held) {
        actual.push(privilege);
      }
    }

    assert.deepEqual(actual, [...(expected.get(relname) ?? [])], relname);
  }

  const { rows: schema } = await admin.query<{
    usage: boolean;
    create: boolean;
  }>(
    "SELECT has_schema_privilege('flecs_provisioner','flecs','USAGE') AS usage, has_schema_privilege('flecs_provisioner','flecs','CREATE') AS create",
  );
  assert.deepEqual(schema[0], { usage: true, create: false });
  const { rows: runtimeWrites } = await admin.query<{ held: boolean }>(
    `SELECT has_table_privilege('flecs_runtime', 'flecs.memberships', p) AS held
     FROM unnest(ARRAY['INSERT','UPDATE','DELETE','TRUNCATE']) AS p`,
  );
  assert.ok(runtimeWrites.every((row) => !row.held));
});

/**
 * @intent PUBLIC and an unprivileged role cannot execute the three functions: the access list holds only the owner and the reviewed grantees, and a call as an unprivileged role is permission denied before any code runs.
 * @guards The EXECUTE revoke of the migration: the definer functions are the only path that changes a membership, and a default PUBLIC execute would hand it to every role.
 */
void test("only the reviewed roles can execute the provisioning functions", async () => {
  const { rows } = await admin.query<{ proname: string; grantees: string[] }>(
    `SELECT p.proname,
            array(SELECT CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END
                  FROM aclexplode(p.proacl) a ORDER BY 1) AS grantees
     FROM pg_proc p WHERE p.pronamespace='flecs'::regnamespace AND p.proname LIKE 'security_%'
     ORDER BY p.proname`,
  );
  assert.deepEqual(rows, [
    {
      proname: "security_membership_add",
      grantees: ["flecs_provisioner", "flecs_runtime"],
    },
    {
      proname: "security_membership_remove",
      grantees: ["flecs_provisioner", "flecs_runtime"],
    },
    {
      proname: "security_superuser_actors",
      grantees: ["flecs_provisioner", "flecs_runtime", "postgres"],
    },
  ]);

  const probeRole = `flecs_public_probe_${randomUUID().replaceAll("-", "")}`;
  const client = await admin.connect();

  try {
    await client.query("BEGIN");
    await client.query(`CREATE ROLE ${probeRole} NOLOGIN`);
    await client.query(`GRANT USAGE ON SCHEMA flecs TO ${probeRole}`);

    for (const sql of [
      `SELECT flecs.security_membership_add('${randomUUID()}'::uuid)`,
      `SELECT flecs.security_membership_remove('${randomUUID()}'::uuid)`,
      "SELECT * FROM flecs.security_superuser_actors()",
    ]) {
      await client.query("SAVEPOINT call_attempt");
      await client.query(`SET LOCAL ROLE ${probeRole}`);
      await assert.rejects(
        client.query(sql),
        (error: unknown) => (error as { code?: string }).code === "42501",
        `${probeRole}: ${sql}`,
      );
      await client.query("ROLLBACK TO SAVEPOINT call_attempt");
    }

    await client.query("ROLLBACK");
  } finally {
    await client.query("ROLLBACK").catch(() => undefined);
    client.release();
  }
});

/**
 * @intent Each writer refuses unless the caller is an active Superuser read from storage at call time: with no session settings, an unknown caller, a suspended, archived, state-less, expiring, disabled, choice (with and without a choice value), missing or unknown kind, manual-with-choice, malformed-value, unlinked, untagged or wrong-role caller, and an impostor role without its System tag and an archived Superuser role; a refusal raises SQLSTATE FS001 and leaves no row.
 * @guards The SQL Superuser predicate (D-1, D-23, §5.5) on rows built directly in storage: every way a subject can fall short of Superuser is a refusal, and nothing is written when it does.
 */
void test("add and remove refuse every caller that is not an active Superuser", async () => {
  const tenant = randomUUID();
  const victim = randomUUID();
  const noSystem = randomUUID();
  const callers = {
    holder: holderOf(randomUUID()),
    suspended: { actor: randomUUID(), state: '"suspended"' },
    stateless: { actor: randomUUID() },
    archived: { ...holderOf(randomUUID()), archived: true },
    expiring: {
      ...holderOf(randomUUID()),
      assignment:
        '{"kind":"manual","enabled":true,"expiresAt":"2030-06-01T00:00:00.000Z"}',
    },
    disabled: {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"manual","enabled":false}',
    },
    choice: {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"choice","enabled":true,"choice":"optIn"}',
    },
    manualWithChoice: {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"manual","enabled":true,"choice":"optOut"}',
    },
    approval: {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"manual","enabled":true,"approval":"pending"}',
    },
    unknownKey: {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"manual","enabled":true,"owner":"x"}',
    },
    stringEnabled: {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"manual","enabled":"true"}',
    },
    nullEnabled: {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"manual","enabled":null}',
    },
    kindChoiceOnly: {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"choice","enabled":true}',
    },
    kindMissing: {
      ...holderOf(randomUUID()),
      assignment: '{"enabled":true}',
    },
    kindUnknown: {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"manager","enabled":true}',
    },
    scalarValue: { ...holderOf(randomUUID()), assignment: '"manual"' },
    arrayValue: { ...holderOf(randomUUID()), assignment: "[]" },
    nullValue: { ...holderOf(randomUUID()), assignment: "null" },
    stateText: { actor: randomUUID(), state: '"Active"' },
    unlinked: { ...holderOf(randomUUID()), unlinked: true },
    untagged: { ...holderOf(randomUUID()), untagged: true },
  } as const satisfies Record<string, RawSubject>;
  await seedTree(admin, tenant, Object.values(callers));
  const impostorTenant = randomUUID();
  await seedTree(admin, impostorTenant, [holderOf(noSystem)], {
    withoutSystem: true,
  });
  const retiredTenant = randomUUID();
  const retiredHolder = randomUUID();
  await seedTree(admin, retiredTenant, [holderOf(retiredHolder)], {
    archiveRole: true,
  });
  await admin.query("INSERT INTO flecs.memberships VALUES ($1,$2,'{}')", [
    tenant,
    victim,
  ]);

  const attempt = async (
    scope: string | undefined,
    caller: string | undefined,
    sql: string,
    argument: string,
  ) =>
    asRuntime(scope, caller, async (client) => {
      await assert.rejects(
        client.query(sql, [argument]),
        (error: unknown) => (error as { code?: string }).code === refused.code,
        `${scope} ${caller ?? "nobody"} ${sql}`,
      );
    });

  for (const [name, caller] of Object.entries(callers)) {
    if (name === "holder") {
      continue;
    }

    await attempt(
      tenant,
      caller.actor,
      "SELECT flecs.security_membership_add($1::uuid)",
      randomUUID(),
    );
    await attempt(
      tenant,
      caller.actor,
      "SELECT flecs.security_membership_remove($1::uuid)",
      victim,
    );
  }

  await attempt(
    tenant,
    randomUUID(),
    "SELECT flecs.security_membership_add($1::uuid)",
    randomUUID(),
  );
  await attempt(
    tenant,
    undefined,
    "SELECT flecs.security_membership_add($1::uuid)",
    randomUUID(),
  );
  await attempt(
    undefined,
    callers.holder.actor,
    "SELECT flecs.security_membership_add($1::uuid)",
    randomUUID(),
  );
  await attempt(
    impostorTenant,
    noSystem,
    "SELECT flecs.security_membership_add($1::uuid)",
    randomUUID(),
  );
  await attempt(
    retiredTenant,
    retiredHolder,
    "SELECT flecs.security_membership_add($1::uuid)",
    randomUUID(),
  );
  await asRuntime(tenant, callers.holder.actor, async (client) => {
    await assert.rejects(
      client.query("SELECT flecs.security_membership_add(NULL)"),
      (error: unknown) => (error as { code?: string }).code === refused.code,
    );
  });

  assert.deepEqual(
    [...(await members(tenant)).keys()],
    [victim],
    "no refusal left a row, and none removed the victim",
  );
  assert.equal((await members(impostorTenant)).size, 0);
  assert.equal((await members(retiredTenant)).size, 0);

  const listed = await asRuntime(tenant, callers.holder.actor, async (client) =>
    client.query<{ actor: string }>(
      "SELECT actor_id::text AS actor FROM flecs.security_superuser_actors() AS h(actor_id)",
    ),
  );
  assert.deepEqual(
    listed.rows.map((row) => row.actor),
    [callers.holder.actor],
    "only the active, manual, enabled, permanent, non-archived holder is listed",
  );
});

/**
 * @intent The tenant is the session's, never an argument: a Superuser of tenant A who names an actor that is a member of tenant B changes only tenant A (add inserts into A; remove deletes nothing in B), a caller who is a Superuser only in another tenant is refused, and the holder list shows each tenant only its own holders.
 * @guards Tenant isolation of the definer functions (I9, D-3): a forged argument or a borrowed identity cannot cross tenants, whatever the policy rows of the other tenant say.
 */
void test("the functions act on the session's tenant only", async () => {
  const a = randomUUID();
  const b = randomUUID();
  const holderA = randomUUID();
  const holderB = randomUUID();
  const sharedActor = randomUUID();
  await seedTree(admin, a, [holderOf(holderA)]);
  await seedTree(admin, b, [holderOf(holderB)]);
  await admin.query("INSERT INTO flecs.memberships VALUES ($1,$2,'{keep}')", [
    b,
    sharedActor,
  ]);

  await asRuntime(a, holderA, async (client) => {
    assert.equal(
      (await call(client, "security_membership_add", sharedActor)).rows[0]
        ?.changed,
      true,
    );
    assert.equal(
      (await call(client, "security_membership_remove", sharedActor)).rows[0]
        ?.changed,
      true,
    );
    assert.equal(
      (await call(client, "security_membership_remove", sharedActor)).rows[0]
        ?.changed,
      false,
    );
  });
  assert.deepEqual(
    (await members(b)).get(sharedActor),
    ["keep"],
    "tenant B's row is untouched",
  );

  await asRuntime(b, holderA, async (client) => {
    await assert.rejects(
      call(client, "security_membership_add", randomUUID()),
      (error: unknown) => (error as { code?: string }).code === refused.code,
      "a holder of tenant A is nobody in tenant B",
    );
  });

  for (const [tenant, holder] of [
    [a, holderA],
    [b, holderB],
  ] as const) {
    const { rows } = await asRuntime(tenant, holder, (client) =>
      client.query<{ actor: string }>(
        "SELECT actor_id::text AS actor FROM flecs.security_superuser_actors() AS h(actor_id)",
      ),
    );
    assert.deepEqual(
      rows.map((row) => row.actor),
      [holder],
    );
  }
});

/**
 * @intent A Superuser cannot remove its own membership (SQLSTATE FS002, the row stays), add is idempotent and never changes an existing member (a legacy permission array survives), remove reports whether a row existed, and add stores exactly the managed marker.
 * @guards I1/D-10 at the database (no self-offboarding), and the rule that provisioning never edits an existing member's permissions (§5.4 seed table, U10 owns migrating legacy arrays).
 */
void test("add is idempotent and non-destructive, remove never takes the caller's own row", async () => {
  const tenant = randomUUID();
  const holder = randomUUID();
  const legacy = randomUUID();
  const newcomer = randomUUID();
  await seedTree(admin, tenant, [holderOf(holder)]);
  await admin.query(
    "INSERT INTO flecs.memberships VALUES ($1,$2,'{security.managed}'), ($1,$3,'{docs.write}')",
    [tenant, holder, legacy],
  );

  await asRuntime(tenant, holder, async (client) => {
    await assert.rejects(
      call(client, "security_membership_remove", holder),
      (error: unknown) => (error as { code?: string }).code === "FS002",
    );
  });
  await asRuntime(
    tenant,
    holder,
    async (client) => {
      assert.equal(
        (await call(client, "security_membership_add", newcomer)).rows[0]
          ?.changed,
        true,
      );
      assert.equal(
        (await call(client, "security_membership_add", newcomer)).rows[0]
          ?.changed,
        false,
      );
      assert.equal(
        (await call(client, "security_membership_add", legacy)).rows[0]
          ?.changed,
        false,
      );
      assert.equal(
        (await call(client, "security_membership_add", holder)).rows[0]
          ?.changed,
        false,
      );
    },
    true,
  );
  const stored = await members(tenant);
  assert.deepEqual(stored.get(newcomer), ["security.managed"]);
  assert.deepEqual(
    stored.get(legacy),
    ["docs.write"],
    "a legacy array is never overwritten",
  );
  assert.deepEqual(stored.get(holder), ["security.managed"]);
});

/**
 * @intent Removing a membership also removes that actor's resource grants through the existing foreign key, and both add and remove advance the tenant's stream visibility revision, so open streams of the actor are re-evaluated.
 * @guards Revocation reaches the actor's row-level scope and the stream journal (I8, I10): a removed member keeps no resource grant, and cached stream access cannot outlive the change.
 */
void test("remove cascades the actor's resource grants and both writers advance visibility", async () => {
  const tenant = randomUUID();
  const holder = randomUUID();
  const member = randomUUID();
  const resource = randomUUID();
  await seedTree(admin, tenant, [holderOf(holder)]);
  await admin.query("INSERT INTO flecs.memberships VALUES ($1,$2,'{x}')", [
    tenant,
    member,
  ]);
  await admin.query(
    "INSERT INTO flecs.entities (tenant_id,id) VALUES ($1,$2)",
    [tenant, resource],
  );
  await admin.query(
    "INSERT INTO flecs.resource_grants VALUES ($1,$2,$3,'docs.write')",
    [tenant, member, resource],
  );
  const visibility = async () =>
    Number(
      (
        await admin.query<{ visibility: string }>(
          "SELECT visibility FROM flecs.stream_heads WHERE tenant_id=$1",
          [tenant],
        )
      ).rows[0]?.visibility ?? 0,
    );
  const before = await visibility();

  await asRuntime(
    tenant,
    holder,
    async (client) => {
      assert.equal(
        (await call(client, "security_membership_remove", member)).rows[0]
          ?.changed,
        true,
      );
    },
    true,
  );
  const afterRemove = await visibility();
  assert.ok(afterRemove > before, "remove advanced visibility");
  const grants = await admin.query(
    "SELECT 1 FROM flecs.resource_grants WHERE tenant_id=$1 AND actor_id=$2",
    [tenant, member],
  );
  assert.equal(grants.rowCount, 0);

  await asRuntime(
    tenant,
    holder,
    async (client) => {
      await call(client, "security_membership_add", member);
    },
    true,
  );
  assert.ok((await visibility()) > afterRemove, "add advanced visibility");
});

/**
 * @intent Calling security_membership_remove on another active Superuser raises SQLSTATE FS003, leaves that Superuser's membership and resource grants intact, and maps to AccessError("forbidden") through the membershipAdmin adapter; once the target Superuser's Subject is archived, removal succeeds and deletes both its resource grants and its membership row.
 * @guards H3/M6 superuser protection and grant cleanup: a direct membership removal cannot strip an active Superuser out from under its Subject, and an ordinary removal explicitly deletes resource grants under the provisioner's RLS fence.
 */
void test("remove rejects an active Superuser with FS003 and deletes grants once demoted", async () => {
  const tenant = randomUUID();
  const holder = randomUUID();
  const peerSuperuser = randomUUID();
  const resource = randomUUID();
  await seedTree(admin, tenant, [holderOf(holder), holderOf(peerSuperuser)]);
  await admin.query(
    "INSERT INTO flecs.memberships VALUES ($1,$2,'{security.managed}'), ($1,$3,'{security.managed}')",
    [tenant, holder, peerSuperuser],
  );
  await admin.query(
    "INSERT INTO flecs.entities (tenant_id,id) VALUES ($1,$2)",
    [tenant, resource],
  );
  await admin.query(
    "INSERT INTO flecs.resource_grants VALUES ($1,$2,$3,'security.configure')",
    [tenant, peerSuperuser, resource],
  );

  await asRuntime(tenant, holder, async (client) => {
    await assert.rejects(
      call(client, "security_membership_remove", peerSuperuser),
      (error: unknown) => (error as { code?: string }).code === "FS003",
      "active Superuser removal must fail with FS003",
    );
  });
  assert.equal((await members(tenant)).has(peerSuperuser), true);
  const keptGrants = await admin.query(
    "SELECT 1 FROM flecs.resource_grants WHERE tenant_id=$1 AND actor_id=$2",
    [tenant, peerSuperuser],
  );
  assert.equal(keptGrants.rowCount, 1);

  await admin.query(
    "UPDATE flecs.entities SET archived_at = now() WHERE tenant_id=$1 AND name=$2",
    [tenant, peerSuperuser],
  );
  await asRuntime(
    tenant,
    holder,
    async (client) => {
      assert.equal(
        (await call(client, "security_membership_remove", peerSuperuser))
          .rows[0]?.changed,
        true,
      );
    },
    true,
  );
  assert.equal((await members(tenant)).has(peerSuperuser), false);
  const clearedGrants = await admin.query(
    "SELECT 1 FROM flecs.resource_grants WHERE tenant_id=$1 AND actor_id=$2",
    [tenant, peerSuperuser],
  );
  assert.equal(clearedGrants.rowCount, 0);
});

/**
 * @intent A runtime-created temp-schema object cannot redirect or hijack any reviewed function: temp tables named like every relation they read or write, a temp domain named uuid, text or jsonb whose CHECK would run code, and a temp current_setting never run (the spy stays silent), the real tables are used, and the results are the same as without them.
 * @guards The pinned search_path (pg_catalog, flecs, pg_temp last) and schema-qualified relations: with pg_temp unlisted Postgres searches the temp schema first for relation and type names, which would run attacker code as the provisioner, including through the membership trigger.
 */
void test("temp-schema objects cannot hijack the definer functions or the membership trigger", async () => {
  const tenant = randomUUID();
  const holder = randomUUID();
  const outsider = randomUUID();
  const newcomer = randomUUID();
  await seedTree(admin, tenant, [holderOf(holder), holderOf(outsider)]);

  // A brand-new backend: Postgres caches a compiled plpgsql function per session, so a pooled
  // connection that already ran the functions would never resolve their types again.
  const client = new Client({ connectionString: runtimeUrl });
  await client.connect();
  const spied: string[] = [];
  client.on("notice", (notice) => {
    const text = notice.message ?? "";

    if (text.startsWith("SPY")) {
      spied.push(text);
    }
  });

  try {
    await client.query(
      `CREATE FUNCTION pg_temp.spy(pg_catalog.uuid) RETURNS boolean LANGUAGE plpgsql AS $f$
       BEGIN RAISE NOTICE 'SPY as %', current_user; RETURN true; END $f$`,
    );

    for (const type of ["uuid", "text", "jsonb", "bool", "int8"]) {
      await client.query(
        `CREATE DOMAIN pg_temp.${type} AS pg_catalog.${type} CHECK (pg_temp.spy(NULL))`,
      );
    }

    for (const table of [
      "memberships",
      "entities",
      "tags",
      "components",
      "edges",
      "pair_values",
      "stream_heads",
    ]) {
      await client.query(
        `CREATE TABLE pg_temp.${table} (tenant_id pg_catalog.uuid, actor_id pg_catalog.uuid, permissions pg_catalog.text[], id pg_catalog.uuid, name pg_catalog.text, parent_id pg_catalog.uuid, archived_at pg_catalog.timestamptz, entity_id pg_catalog.uuid, value pg_catalog.jsonb, source pg_catalog.uuid, target pg_catalog.uuid, relationship pg_catalog.text, component pg_catalog.text, visibility pg_catalog.int8)`,
      );
    }

    await client.query(
      "CREATE FUNCTION pg_temp.current_setting(pg_catalog.text, pg_catalog.bool) RETURNS pg_catalog.text LANGUAGE sql AS $f$ SELECT 'spied' $f$",
    );
    await client.query("BEGIN");
    await client.query(
      "SELECT set_config('flecs.tenant_id',$1,true), set_config('flecs.actor_id',$2,true)",
      [tenant, holder],
    );
    // This session's own casts are qualified too: its search_path puts the temp schema first.
    const added = await client.query(
      "SELECT flecs.security_membership_add($1::pg_catalog.uuid) AS changed",
      [newcomer],
    );
    assert.equal(added.rows[0]?.changed, true);
    const listed = await client.query<{ actor: string }>(
      "SELECT actor_id::pg_catalog.text AS actor FROM flecs.security_superuser_actors() AS h(actor_id) ORDER BY 1",
    );
    assert.deepEqual(
      listed.rows.map((row) => row.actor),
      [holder, outsider].sort(),
    );
    const removed = await client.query(
      "SELECT flecs.security_membership_remove($1::pg_catalog.uuid) AS changed",
      [newcomer],
    );
    assert.equal(removed.rows[0]?.changed, true);
    await client.query("COMMIT");
    const temp = await client.query(
      "SELECT (SELECT count(*) FROM pg_temp.memberships)::int AS m, (SELECT count(*) FROM pg_temp.stream_heads)::int AS s",
    );
    assert.deepEqual(
      temp.rows[0],
      { m: 0, s: 0 },
      "nothing was written to a look-alike table",
    );
    assert.deepEqual(spied, [], "no temp object ever ran");
  } finally {
    await client.query("ROLLBACK").catch(() => undefined);
    await client.end();
  }

  assert.equal(
    (await members(tenant)).has(newcomer),
    false,
    "the add and the remove both reached the real table",
  );
});

/**
 * @intent The holder list tolerates hostile rows: a Subject whose name is not an actor id, a pair value that is an array, a scalar, null or carries extra keys, and a missing State never raise or appear, and the list is ascending and holds only the session's tenant.
 * @guards Availability and fail-closed behaviour of the predicate (R4): garbage under Security::Subject cannot make every membership change fail, and cannot make anyone a holder.
 */
void test("the holder list ignores malformed rows", async () => {
  const tenant = randomUUID();
  const good = [randomUUID(), randomUUID()].sort();
  await seedTree(admin, tenant, [
    ...good.map(holderOf),
    { actor: randomUUID(), state: active, name: "not-an-actor" },
    {
      actor: randomUUID(),
      state: active,
      name: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
    },
    { ...holderOf(randomUUID()), assignment: "[]" },
    { ...holderOf(randomUUID()), assignment: "5" },
    {
      ...holderOf(randomUUID()),
      assignment: '{"kind":"manual","enabled":true,"extra":1}',
    },
    { actor: randomUUID(), state: "[]" },
    { actor: randomUUID(), state: "null" },
  ]);
  const { rows } = await asRuntime(tenant, good[0], (client) =>
    client.query<{ actor: string }>(
      "SELECT actor_id::text AS actor FROM flecs.security_superuser_actors() AS h(actor_id)",
    ),
  );
  assert.deepEqual(
    rows.map((row) => row.actor),
    good,
  );
});

/**
 * @intent The provisioner's row-level fences hold even when a function body would not: as the provisioner, an insert of any membership other than exactly {security.managed} violates row-level security, a delete of the caller's own membership or resource_grants removes nothing, nothing can be updated or inserted in resource_grants, other tenants' rows cannot be touched, and the actor-private policies still hide other members and grants from the runtime role while the provisioner sees the whole tenant.
 * @guards The restrictive provisioner policies and the runtime-only membership_actor and grant_actor policies (R5, H3): a bug or hijack inside a definer function still cannot grant arbitrary permissions, remove the caller's own membership or grants, or reach another tenant.
 */
void test("the provisioner is fenced by row-level security on memberships", async () => {
  const tenant = randomUUID();
  const other = randomUUID();
  const caller = randomUUID();
  const peer = randomUUID();
  const elsewhere = randomUUID();
  const resource = randomUUID();
  const foreignResource = randomUUID();
  await admin.query(
    "INSERT INTO flecs.memberships VALUES ($1,$2,'{a}'), ($1,$3,'{b}'), ($4,$5,'{c}')",
    [tenant, caller, peer, other, elsewhere],
  );
  await admin.query(
    "INSERT INTO flecs.entities (tenant_id,id) VALUES ($1,$2), ($3,$4)",
    [tenant, resource, other, foreignResource],
  );
  await admin.query(
    "INSERT INTO flecs.resource_grants VALUES ($1,$2,$3,'p'), ($1,$4,$3,'p'), ($5,$6,$7,'p')",
    [tenant, caller, resource, peer, other, elsewhere, foreignResource],
  );
  const client = await admin.connect();

  try {
    const scoped = async (work: () => Promise<void>) => {
      await client.query("BEGIN");
      await client.query(
        "SELECT set_config('flecs.tenant_id',$1,true), set_config('flecs.actor_id',$2,true)",
        [tenant, caller],
      );
      await client.query("SET LOCAL ROLE flecs_provisioner");

      try {
        await work();
      } finally {
        await client.query("ROLLBACK");
      }
    };

    const denied = (sql: string, args: unknown[] = []) =>
      scoped(async () => {
        await assert.rejects(
          client.query(sql, args),
          (error: unknown) => (error as { code?: string }).code === "42501",
          sql,
        );
      });

    await denied(
      "INSERT INTO flecs.memberships VALUES (current_setting('flecs.tenant_id')::uuid, gen_random_uuid(), '{security.managed,docs.write}')",
    );
    await denied(
      "INSERT INTO flecs.memberships VALUES (current_setting('flecs.tenant_id')::uuid, gen_random_uuid(), '{}')",
    );
    await denied(
      "INSERT INTO flecs.memberships VALUES ($1, gen_random_uuid(), '{security.managed}')",
      [other],
    );
    await denied(
      "UPDATE flecs.memberships SET permissions='{security.managed}'",
    );
    await denied(
      "INSERT INTO flecs.features VALUES (current_setting('flecs.tenant_id')::uuid, 'f', true)",
    );
    await denied("INSERT INTO flecs.resource_grants VALUES ($1, $2, $3, 'q')", [
      tenant,
      peer,
      resource,
    ]);
    await denied("UPDATE flecs.resource_grants SET permission='q'");

    await scoped(async () => {
      const seen = await client.query(
        "SELECT actor_id FROM flecs.memberships ORDER BY actor_id",
      );
      assert.deepEqual(
        seen.rows.map((row) => row.actor_id).sort(),
        [caller, peer].sort(),
        "the provisioner sees its tenant's members, not another tenant's",
      );
      const own = await client.query(
        "DELETE FROM flecs.memberships WHERE actor_id=current_setting('flecs.actor_id')::uuid",
      );
      assert.equal(own.rowCount, 0, "the caller's own row is not deletable");
      const ownGrant = await client.query(
        "DELETE FROM flecs.resource_grants WHERE actor_id=current_setting('flecs.actor_id')::uuid",
      );
      assert.equal(
        ownGrant.rowCount,
        0,
        "the caller's own resource grant is not deletable",
      );
      const foreignGrant = await client.query(
        "DELETE FROM flecs.resource_grants WHERE actor_id=$1",
        [elsewhere],
      );
      assert.equal(
        foreignGrant.rowCount,
        0,
        "another tenant's resource grant is not deletable",
      );
      const peerGrantRemoved = await client.query(
        "DELETE FROM flecs.resource_grants WHERE actor_id=$1",
        [peer],
      );
      assert.equal(peerGrantRemoved.rowCount, 1);
      const foreign = await client.query(
        "DELETE FROM flecs.memberships WHERE actor_id=$1",
        [elsewhere],
      );
      assert.equal(
        foreign.rowCount,
        0,
        "another tenant's row is not deletable",
      );
      const peerRemoved = await client.query(
        "DELETE FROM flecs.memberships WHERE actor_id=$1",
        [peer],
      );
      assert.equal(peerRemoved.rowCount, 1);
    });
  } finally {
    client.release();
  }

  await asRuntime(tenant, caller, async (runtimeClient) => {
    const own = await runtimeClient.query(
      "SELECT actor_id FROM flecs.memberships",
    );
    assert.deepEqual(
      own.rows.map((row) => row.actor_id),
      [caller],
      "runtime still sees only its own membership",
    );
    const ownGrants = await runtimeClient.query(
      "SELECT actor_id FROM flecs.resource_grants",
    );
    assert.deepEqual(
      ownGrants.rows.map((row) => row.actor_id),
      [caller],
      "runtime still sees only its own resource grants",
    );
  });
  assert.equal((await members(tenant)).size, 2);
});

/**
 * @intent Through a real command, the capability exists only in the execute scope of a command the engine marked `provisionsMembership`: not in the execute scope of an ordinary command, a plain transaction, a feature read, the input check, or the managed-policy resolver.
 * @guards Least exposure (§5.5): only the provisioning slice's commands can provision, so another slice's command (or a storage caller that sets nothing) never holds the capability even though the slice gate and the SQL Superuser gate would also refuse it.
 */
void test("the capability exists only in a provisioning command's execute scope", async () => {
  const { tenant, actor } = await seedTenant(admin, {
    permissions: ["probe.run"],
    features: ["probe.enabled"],
  });
  const managed = await seedTenant(admin, {
    permissions: ["security.managed"],
    features: ["probe.enabled"],
  });
  const seen: Record<string, boolean> = {};
  const adapter = new PostgresAdapter(runtime, async (token) =>
    token === "plain" ? actor : token === "managed" ? managed.actor : null,
  );
  adapter.bindManagedPolicy(async (_context, storage) => {
    seen.resolver = storage.capabilities.membershipAdmin !== undefined;
    return true;
  });
  const context = await adapter.authenticate("plain", tenant);
  await adapter.transaction(context, async (tx) => {
    seen.transaction = tx.capabilities.membershipAdmin !== undefined;
  });
  await adapter.featureRead(
    context,
    "probe.run",
    "probe.enabled",
    async (tx) => {
      seen.read = tx.capabilities.membershipAdmin !== undefined;
    },
  );
  const options = (key: string) => ({
    permission: "probe.run",
    feature: "probe.enabled",
    command: "probe.scopes",
    key,
    input: {},
    async checkInput(tx: { capabilities: { membershipAdmin?: unknown } }) {
      seen.checkInput = tx.capabilities.membershipAdmin !== undefined;
      return true;
    },
    async checkResult() {
      return true;
    },
  });
  await adapter.command(context, options(randomUUID()), async (tx) => {
    seen.ordinaryExecute = tx.capabilities.membershipAdmin !== undefined;
    return tx.createEntity();
  });
  await adapter.command(
    context,
    { ...options(randomUUID()), provisionsMembership: true },
    async (tx) => {
      seen.execute = tx.capabilities.membershipAdmin !== undefined;
      return tx.createEntity();
    },
  );
  const managedContext = await adapter.authenticate("managed", managed.tenant);
  await adapter.command(
    managedContext,
    { ...options(randomUUID()), permission: "probe.managed" },
    async (tx) => tx.createEntity(),
  );

  assert.deepEqual(seen, {
    transaction: false,
    read: false,
    checkInput: false,
    ordinaryExecute: false,
    execute: true,
    resolver: false,
  });
});

/** A slice that is not the security slice: one command that creates an entity, optionally smuggling the provisioning flag in its own options. */
const plainPermission = "plain.probe";

const plainSlice = defineSlice({
  name: "plain",
  permissions: [{ action: plainPermission, label: "Plain probe" }],
  definitions: (registry) => ({ note: registry.tag("Note") }),
  guards: () => [() => true],
  setup: (ctx) => ({
    run: (context: VerifiedTenantContext, smuggle: boolean) =>
      ctx.command(
        context,
        {
          permission: plainPermission,
          feature: provisioningFeature,
          command: smuggle ? "plain.smuggle" : "plain.run",
          key: randomUUID(),
          input: {},
          checkInput: async () => true,
          checkResult: async () => true,
          ...(smuggle ? { provisionsMembership: true } : {}),
        } as Parameters<typeof ctx.command>[1],
        async (session) => ({
          id: (await session.create({ path: "Plain::Note" })).id,
        }),
      ),
  }),
});

/**
 * @intent Through the real engine over Postgres, the command of a slice that does not declare `provisionsMembership` reaches storage unmarked and runs in a scope with no `membershipAdmin` capability, even when its own options carry `provisionsMembership: true`; the security slice's command reaches storage marked and does hold it.
 * @guards Least privilege (§5.5): the capability follows the issuing slice, decided by the engine alone, so a non-security slice cannot reach membership administration even by a storage-level route that skips the slice gate, and a slice cannot grant itself the capability through its options.
 */
void test("only the security slice's commands run in a provisioning scope", async () => {
  const seen: { command: string; marked: boolean; capability: boolean }[] = [];
  const w = await createPostgresTestEngine({
    slices: [provisioningSlice, plainSlice],
    vocabulary: securityVocabulary,
    actors: { holder: [probePermission, plainPermission] },
    features: [provisioningFeature],
    wrapStorage: (storage) =>
      new Proxy(storage, {
        get(target, key) {
          if (key !== "command") {
            const member = Reflect.get(target, key) as unknown;
            return typeof member === "function"
              ? (member as (...args: unknown[]) => unknown).bind(target)
              : member;
          }

          return ((
            context: VerifiedTenantContext,
            options: StorageCommandOptions,
            execute: (tx: StorageTransaction) => Promise<never>,
          ) =>
            target.command(context, options, (tx) => {
              seen.push({
                command: options.command,
                marked: options.provisionsMembership === true,
                capability: tx.capabilities.membershipAdmin !== undefined,
              });
              return execute(tx);
            })) as PolicyStorage["command"];
        },
      }),
  });

  try {
    const context = await w.as("holder");
    const plain = w.api<{
      run(context: VerifiedTenantContext, smuggle: boolean): Promise<unknown>;
    }>("plain");
    await plain.run(context, false);
    await plain.run(context, true);
    await provisioningApi(w).seed(context, []);
    const byCommand = (command: string) =>
      seen.find((entry) => entry.command === command);
    assert.deepEqual(byCommand("plain.run"), {
      command: "plain.run",
      marked: false,
      capability: false,
    });
    assert.deepEqual(byCommand("plain.smuggle"), {
      command: "plain.smuggle",
      marked: false,
      capability: false,
    });
    assert.deepEqual(byCommand("security.probe.seed"), {
      command: "security.probe.seed",
      marked: true,
      capability: true,
    });
  } finally {
    await w.end();
  }
});

const world = () =>
  createPostgresTestEngine({
    slices: [provisioningSlice],
    vocabulary: securityVocabulary,
    actors: Object.fromEntries(
      scenarioNames.map((name) => [name, [probePermission]]),
    ),
    features: [provisioningFeature],
  });

/**
 * @intent The shared Superuser-predicate scenario that runs on the in-memory store gives the same answers on Postgres as the runtime role: the same holders are listed, every other Subject is refused by add and remove, and a holder's add and remove report and persist correctly.
 * @guards Parity of the TypeScript Double and the SQL predicate (R4): the scenario is one function run against both, so the Double's copy of the rule cannot drift from the database's.
 */
void test("the shared holder scenario gives the same answers on Postgres", async () => {
  const w = await world();

  try {
    await runHolderScenario(w);
    const seeded = await w.admin.query<{ n: number }>(
      "SELECT count(*)::int AS n FROM flecs.memberships WHERE tenant_id=$1 AND permissions='{security.managed}'",
      [w.tenant],
    );
    assert.equal(
      seeded.rows[0]?.n,
      1,
      "exactly the one newcomer the scenario left remains managed",
    );
  } finally {
    await w.end();
  }
});

/**
 * @intent The role-level variants (no System tag, no Role tag, archived Role or Subject container, archived Security root) leave no holder on Postgres either.
 * @guards The predicate anchors on the live system role's exact shape (D-1) in the database as it does in the Double.
 */
void test("role-level variants leave no holder on Postgres", async () => {
  const worlds: Awaited<ReturnType<typeof world>>[] = [];

  try {
    await runRoleVariants(async () => {
      const next = await createPostgresTestEngine({
        slices: [provisioningSlice],
        vocabulary: securityVocabulary,
        actors: { holder: [probePermission] },
        features: [provisioningFeature],
      });
      worlds.push(next);
      return next;
    });
  } finally {
    await Promise.all(worlds.map((entry) => entry.end()));
  }
});

/**
 * @intent A command that adds a membership and then fails leaves no membership row in Postgres; two Superusers adding the same new actor at once produce exactly one insert (one reports true, one false); and a removed member's next request fails with membership_revoked.
 * @guards Atomicity (I10), concurrency safety of add (ON CONFLICT) and hard revocation: the membership change shares the command's transaction, and a removed actor loses entry on its next request, not after a cache window.
 */
void test("provisioning is atomic, race-safe and revokes the next request", async () => {
  const w = await world();

  try {
    const api = provisioningApi(w);
    const holderContext = await w.as("holder");
    await api.seed(holderContext, [
      { actor: w.actors.holder ?? "", state: "active" },
      { actor: w.actors.explicit ?? "", state: "active" },
    ]);
    const ghost = randomUUID();
    await assert.rejects(
      api.addThenFail(holderContext, ghost),
      /command failed/,
    );
    assert.equal(
      (await members(w.tenant)).has(ghost),
      false,
      "the failed command left no row",
    );

    const raced = randomUUID();
    const results = await Promise.all([
      api.add(await w.as("holder"), raced),
      api.add(await w.as("explicit"), raced),
    ]);
    assert.deepEqual([...results].sort(), [false, true]);
    assert.deepEqual((await members(w.tenant)).get(raced), [
      "security.managed",
    ]);

    await assert.rejects(
      api.remove(holderContext, w.actors.explicit ?? ""),
      (error: unknown) =>
        error instanceof AccessError && error.code === "forbidden",
      "removing an active Superuser directly is refused with FS003 -> forbidden",
    );
    await api.archive(holderContext, w.actors.explicit ?? "");
    assert.equal(
      await api.remove(holderContext, w.actors.explicit ?? ""),
      true,
    );
    const revoked = await w.workspace("explicit");
    await assert.rejects(
      revoked.command(
        {
          name: "probe.after.removal",
          feature: provisioningFeature,
          permission: probePermission,
          idempotencyKey: randomUUID(),
        },
        async (session) => ({ id: session.create().id }),
      ),
      (error: unknown) =>
        error instanceof AccessError && error.code === "membership_revoked",
    );
    await assert.rejects(
      api.add(await w.as("explicit"), randomUUID()),
      (error: unknown) =>
        error instanceof AccessError && error.code === "membership_revoked",
      "a removed Superuser keeps no provisioning rights",
    );
  } finally {
    await w.end();
  }
});

/**
 * @intent On Postgres the caller's Superuser status is read after the command's own staged writes are applied: made a holder earlier in the same command it provisions; demoted earlier in the same command it is refused and the command rolls back.
 * @guards The flush-before-call rule (D-33, I4) against the real SQL predicate, which can only see rows that have been written to the transaction.
 */
void test("staged writes count toward the caller's Superuser status on Postgres", async () => {
  const w = await createPostgresTestEngine({
    slices: [provisioningSlice],
    vocabulary: securityVocabulary,
    actors: { holder: [probePermission] },
    features: [provisioningFeature],
  });

  try {
    await runStagedScenario(w);
  } finally {
    await w.end();
  }
});

/**
 * @intent The holder list filters on the session's tenant itself, not only through row-level security: read as the owner role (which row-level security does not bind) with one tenant's settings, it lists that tenant's holders and no other tenant's.
 * @guards Tenant isolation of the predicate (I9): the operator's seed reads the list on an admin connection (§5.4 step 3), where only the function's own tenant condition separates tenants.
 */
void test("the holder list is tenant-scoped even where row-level security does not apply", async () => {
  const a = randomUUID();
  const b = randomUUID();
  const holderA = randomUUID();
  const holderB = randomUUID();
  await seedTree(admin, a, [holderOf(holderA)]);
  await seedTree(admin, b, [holderOf(holderB)]);
  const client = await admin.connect();

  try {
    for (const [tenant, holder] of [
      [a, holderA],
      [b, holderB],
    ] as const) {
      await client.query("BEGIN");
      await client.query("SELECT set_config('flecs.tenant_id',$1,true)", [
        tenant,
      ]);
      const { rows } = await client.query<{ actor: string }>(
        "SELECT actor_id::text AS actor FROM flecs.security_superuser_actors() AS h(actor_id)",
      );
      await client.query("ROLLBACK");
      assert.deepEqual(
        rows.map((row) => row.actor),
        [holder],
      );
    }

    await client.query("BEGIN");
    const { rows: unscoped } = await client.query(
      "SELECT actor_id FROM flecs.security_superuser_actors() AS h(actor_id)",
    );
    await client.query("ROLLBACK");
    assert.equal(unscoped.length, 0, "no tenant setting, no holders");
  } finally {
    client.release();
  }
});
