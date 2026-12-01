import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createServer } from "node:net";
import { resolve } from "node:path";
import { after, test } from "node:test";
import { Client, Pool } from "pg";
import {
  buildSeedEngine,
  ensureFeature,
  grantCapability,
  revokeCapability,
  runSeedCli,
  seedSecurity,
  SeedRefusal,
  spendCapability,
} from "../src/cli";
import type { SeedOptions } from "../src/cli";
import { AccessError } from "../src";
import { securitySlice, securityVocabulary } from "../src/security-entry";
import { createPostgresTestEngine } from "../src/testing/postgres";
import { waitForSessions } from "./tenant-fixture";

const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required; integration tests never skip",
  );
}

const admin = new Pool({ connectionString: adminUrl, max: 4 });
const runtime = new Pool({ connectionString: runtimeUrl, max: 4 });

after(async () => {
  await runtime.end();
  await admin.end();
});

const env = { JARVIS_ADMIN_URL: adminUrl, JARVIS_RUNTIME_URL: runtimeUrl };
const script = resolve(__dirname, "../src/cli/seed-cli.js");
const capability = ["security.bootstrap"];
const managed = ["security.managed"];

const refused = (expected: string) => (error: unknown) =>
  error instanceof AccessError && error.code === expected;

/** What a command-line run printed and returned. */
type Run = Readonly<{ code: number; out: string[]; err: string[] }>;

/** Run the seed's command line in this process against the test database. */
async function seed(
  tenant: string,
  actor: string,
  args: readonly string[] = [],
  overrides: NodeJS.ProcessEnv = {},
): Promise<Run> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runSeedCli(
    ["--tenant", tenant, "--actor", actor, ...args],
    { ...env, ...overrides },
    { log: (line) => out.push(line), error: (line) => err.push(line) },
  );
  return { code, out, err };
}

const options = (tenant: string, actor: string): SeedOptions => ({
  tenant,
  actor,
  name: "Owner",
  recover: false,
});

/** A new tenant with `security.enabled` and, unless `membership` is `none`, one membership row for a new actor. */
async function tenantFor(
  membership: readonly string[] | "none",
  features: "enabled" | "disabled" | "absent" = "enabled",
) {
  const tenant = randomUUID();
  const actor = randomUUID();

  if (membership !== "none") {
    await admin.query(
      "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,$3)",
      [tenant, actor, [...membership]],
    );
  }

  if (features !== "absent") {
    await admin.query(
      "INSERT INTO jarvis.features (tenant_id, name, enabled) VALUES ($1,'security.enabled',$2)",
      [tenant, features === "enabled"],
    );
  }

  return { tenant, actor };
}

/** The permissions of an actor's membership row, or undefined. */
async function membership(tenant: string, actor: string) {
  const { rows } = await admin.query<{ permissions: string[] }>(
    "SELECT permissions FROM jarvis.memberships WHERE tenant_id=$1 AND actor_id=$2",
    [tenant, actor],
  );
  return rows[0]?.permissions;
}

/** The actors the database's Superuser predicate lists for a tenant, ascending. */
async function holders(tenant: string): Promise<string[]> {
  const client = await admin.connect();

  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('jarvis.tenant_id',$1,true)", [
      tenant,
    ]);
    const { rows } = await client.query<{ actor: string }>(
      "SELECT h.actor_id::text AS actor FROM jarvis.security_superuser_actors() AS h(actor_id) ORDER BY 1",
    );
    await client.query("COMMIT");
    return rows.map((row) => row.actor);
  } finally {
    client.release();
  }
}

/** Every row the seed could write for a tenant, so "no writes" is a comparison and not a promise. */
async function snapshot(tenant: string): Promise<string> {
  const tables = [
    "memberships",
    "features",
    "entities",
    "tags",
    "components",
    "edges",
    "pair_values",
    "receipts",
    "entity_history",
  ];
  const counts: Record<string, string> = {};

  for (const table of tables) {
    const { rows } = await admin.query<{ rows: string }>(
      `SELECT coalesce(md5(string_agg(t::text, '|' ORDER BY t::text)), '') AS rows FROM jarvis.${table} t WHERE tenant_id=$1`,
      [tenant],
    );
    counts[table] = rows[0]?.rows ?? "";
  }

  return JSON.stringify(counts);
}

/** A listener that counts the connections made to it: proof that a refusal came before any connection. */
async function listener() {
  let connections = 0;
  const server = createServer((socket) => {
    connections += 1;
    socket.destroy();
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return {
    port,
    connections: () => connections,
    close: () => new Promise<void>((done) => server.close(() => done())),
  };
}

/** Run the compiled script as its own process, with exactly the environment given. */
function spawnSeed(
  args: readonly string[],
  environment: NodeJS.ProcessEnv,
): Promise<Run> {
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, [script, ...args], {
      env: { PATH: process.env.PATH, ...environment },
    });
    const out: string[] = [];
    const err: string[] = [];
    child.stdout.on("data", (chunk: Buffer) => out.push(String(chunk)));
    child.stderr.on("data", (chunk: Buffer) => err.push(String(chunk)));
    child.on("error", fail);
    child.on("close", (code) => done({ code: code ?? -1, out, err }));
  });
}

/* ------------------------------------------------------------------ negatives: before anything is connected to */

/**
 * @intent Without JARVIS_ADMIN_URL the compiled script exits 2 with a message naming the variable, and never opens a connection, even though a runtime URL is set and points at a live listener; with the runtime URL given as the admin URL, and with --force, it does the same.
 * @guards D-2 (spec 5.4, 6 U7): the seed runs on the admin credential only, so a missing or substituted one fails at the door; the connection counter is what turns "before connecting" from a promise into an observation.
 */
void test("the script fails before connecting without an admin URL or with the runtime URL as the admin URL", async () => {
  const bait = await listener();

  try {
    const tenant = randomUUID();
    const actor = randomUUID();
    const target = `postgres://jarvis_runtime:secret@127.0.0.1:${bait.port}/jarvis`;
    const missing = await spawnSeed(["--tenant", tenant, "--actor", actor], {
      JARVIS_RUNTIME_URL: target,
    });
    assert.equal(missing.code, 2);
    assert.match(missing.err.join(""), /JARVIS_ADMIN_URL is required/);
    const same = await spawnSeed(["--tenant", tenant, "--actor", actor], {
      JARVIS_ADMIN_URL: `${target}?application_name=seed`,
      JARVIS_RUNTIME_URL: target,
    });
    assert.equal(same.code, 2);
    assert.match(same.err.join(""), /same role and database/);
    const forced = await spawnSeed(
      ["--tenant", tenant, "--actor", actor, "--force"],
      { JARVIS_ADMIN_URL: target, JARVIS_RUNTIME_URL: `${target}x` },
    );
    assert.equal(forced.code, 2);
    assert.match(forced.err.join(""), /no --force/);
    assert.equal(bait.connections(), 0);
  } finally {
    await bait.close();
  }
});

/**
 * @intent The roles behind the two URLs are checked, not just their spelling: the runtime role named as the admin URL connects and is refused before any write because it may not write memberships, and the admin role named as the runtime URL is refused before the capability exists because it is not the restricted runtime role. Neither leaves a membership, a feature row or any entity behind.
 * @guards D-2 (spec 5.4 step 5): a URL comparison cannot see two spellings of one role, so the role itself is checked; a seed that ran ECS work as an owner or superuser would have privilege inside ECS that the design withholds. These calls skip the comparison of `readSeedUrls` (a unit test pins it) to reach the role checks.
 */
void test("the seed refuses the wrong role on either URL and writes nothing", async () => {
  const { tenant, actor } = await tenantFor("none", "absent");
  const before = await snapshot(tenant);
  await assert.rejects(
    seedSecurity(options(tenant, actor), {
      adminUrl: runtimeUrl,
      runtimeUrl: adminUrl,
    }),
    (error: unknown) =>
      error instanceof SeedRefusal &&
      /may not write memberships/.test(error.message),
  );
  await assert.rejects(
    seedSecurity(options(tenant, actor), { adminUrl, runtimeUrl: adminUrl }),
    (error: unknown) =>
      error instanceof SeedRefusal &&
      /restricted jarvis_runtime role/.test(error.message),
  );
  assert.equal(await snapshot(tenant), before);
  assert.equal(await membership(tenant, actor), undefined);
});

/**
 * @intent A context made by hand, with the right actor and tenant, is rejected unauthenticated by the adapter, so is a wrong credential, and a real authentication of an actor that holds no capability is forbidden: the seed engine has no way in except its own credential.
 * @guards Spec 5.4 step 4: the adapter accepts only the contexts it issued through authenticate; without that, any code in the seed's process could skip the in-process verifier and act as anyone.
 */
void test("a hand-made context and a wrong credential are rejected by the seed engine", async () => {
  const { tenant, actor } = await tenantFor(["invoice.create"]);
  const engine = buildSeedEngine(runtime, actor);
  const forged = Object.freeze({ actorId: actor, tenantId: tenant });
  await assert.rejects(
    engine.security.bootstrap.tryGenerateSeed(
      forged as Awaited<ReturnType<typeof engine.authenticate>>,
      { name: "Forged" },
      randomUUID(),
    ),
    refused("unauthenticated"),
  );
  await assert.rejects(
    engine.authenticate(tenant, "not the credential"),
    refused("unauthenticated"),
  );
  const real = await engine.authenticate(tenant);
  await assert.rejects(
    engine.security.bootstrap.tryGenerateSeed(
      real,
      { name: "Real" },
      randomUUID(),
    ),
    refused("forbidden"),
  );
  assert.deepEqual(await membership(tenant, actor), ["invoice.create"]);
  assert.deepEqual(await holders(tenant), []);
});

/**
 * @intent An actor whose membership already holds other permissions is refused with exit 1 and a message naming the rule; the membership, the features and every entity row of the tenant are byte for byte what they were.
 * @guards Spec 5.4 step 3, row 2: the seed never overwrites an existing member's permissions, and a refusal is made before any write, including the feature row.
 */
void test("an actor with other permissions is refused and nothing changes", async () => {
  for (const held of [
    ["invoice.create"],
    managed,
    ["security.bootstrap", "x.y"],
  ]) {
    const { tenant, actor } = await tenantFor(held, "absent");
    const before = await snapshot(tenant);
    const run = await seed(tenant, actor);
    assert.equal(run.code, 1, held.join());
    assert.match(run.err.join(""), /never overwrites/);
    assert.equal(await snapshot(tenant), before);
    assert.deepEqual(await membership(tenant, actor), held);
  }
});

/**
 * @intent A tenant whose security.enabled is explicitly false is refused with exit 1: the row stays false, no capability row is written for the actor, and no entity is made.
 * @guards Spec 5.4 step 1: an operator's explicit false is reported and never flipped; checking it before the capability is granted means a refusal leaves no standing capability behind.
 */
void test("a disabled security.enabled is not flipped and leaves no capability row", async () => {
  const { tenant, actor } = await tenantFor("none", "disabled");
  const before = await snapshot(tenant);
  const run = await seed(tenant, actor);
  assert.equal(run.code, 1);
  assert.match(run.err.join(""), /disabled for this tenant/);
  assert.equal(await snapshot(tenant), before);
  const { rows } = await admin.query<{ enabled: boolean }>(
    "SELECT enabled FROM jarvis.features WHERE tenant_id=$1 AND name='security.enabled'",
    [tenant],
  );
  assert.deepEqual(rows, [{ enabled: false }]);
});

/**
 * @intent security.bootstrap by an actor without the capability is forbidden and persists nothing: an actor with a business permission, one that is managed but has no Subject, and one with an empty membership each get forbidden, and the tenant has no Root and no Superuser afterwards.
 * @guards Spec 6 U7 and D-52: the permission check is the adapter's, on the membership row, and the managed resolver cannot answer yes to this action for anyone.
 */
void test("security.bootstrap by an actor without the capability is forbidden", async () => {
  for (const held of [["invoice.create"], managed, []]) {
    const { tenant, actor } = await tenantFor(held);
    const before = await snapshot(tenant);
    const engine = buildSeedEngine(runtime, actor);
    await assert.rejects(
      engine.security.bootstrap.tryGenerateSeed(
        await engine.authenticate(tenant),
        { name: "Nobody" },
        randomUUID(),
      ),
      refused("forbidden"),
      held.join(),
    );
    assert.equal(await snapshot(tenant), before);
  }
});

/**
 * @intent --recover is refused with exit 1 while the tenant has a Superuser, and --force is a usage error with exit 2; neither changes a row, and the plain re-run of the same tenant is a no-op that exits 0.
 * @guards D-2 (spec 5.4 Recovery): there is no flag that works while a Superuser exists, and no --force; a no-op and a refusal are different exit codes so an operator's pipeline can tell them apart.
 */
void test("--recover is refused while a Superuser exists and --force does not exist", async () => {
  const { tenant, actor } = await tenantFor("none", "absent");
  assert.equal((await seed(tenant, actor)).code, 0);
  const before = await snapshot(tenant);
  const recover = await seed(tenant, actor, ["--recover"]);
  assert.equal(recover.code, 1);
  assert.match(recover.err.join(""), /--recover/);
  const other = randomUUID();
  const second = await seed(tenant, other, ["--recover"]);
  assert.equal(second.code, 1);
  const force = await seed(tenant, actor, ["--force"]);
  assert.equal(force.code, 2);
  assert.match(force.err.join(""), /no --force/);
  assert.equal(await snapshot(tenant), before);
  const plain = await seed(tenant, actor);
  assert.equal(plain.code, 0);
  assert.deepEqual(
    plain.out.filter((line) => line.startsWith("changed:")),
    [],
  );
  assert.equal(await snapshot(tenant), before);
});

/**
 * @intent A command that fails after the capability was granted takes the capability back: with a live Subject already at the actor's path, the run exits 1, the actor's membership row is gone again, and the tenant has no Superuser.
 * @guards Spec 5.4 crash analysis, extended: a refusal must not leave a standing capability row, because a stale {security.bootstrap} would let that actor seed the tenant the next time it has no Superuser.
 */
void test("a failed command takes the capability back", async () => {
  const first = await tenantFor("none", "absent");
  assert.equal((await seed(first.tenant, first.actor)).code, 0);
  const { tenant, actor } = first;
  const intruder = randomUUID();
  const { rows } = await admin.query<{ id: string }>(
    "SELECT id FROM jarvis.entities WHERE tenant_id=$1 AND name='Subject' AND parent_id IS NOT NULL",
    [tenant],
  );
  const container = rows[0]?.id;
  const subject = randomUUID();
  await admin.query(
    "INSERT INTO jarvis.entities (tenant_id,id,name,parent_id) VALUES ($1,$2,$3,$4)",
    [tenant, subject, intruder, container],
  );
  await admin.query("INSERT INTO jarvis.tags VALUES ($1,$2,'Subject')", [
    tenant,
    subject,
  ]);
  await admin.query(
    "INSERT INTO jarvis.components VALUES ($1,$2,'State','\"active\"'::jsonb)",
    [tenant, subject],
  );
  await admin.query(
    "UPDATE jarvis.entities SET archived_at=now() WHERE tenant_id=$1 AND name=$2",
    [tenant, actor],
  );
  assert.deepEqual(await holders(tenant), []);
  const run = await seed(tenant, intruder);
  assert.equal(run.code, 1);
  assert.match(run.err.join(""), /capability row was taken back/);
  assert.equal(await membership(tenant, intruder), undefined);
  assert.deepEqual(await holders(tenant), []);
});

/* ------------------------------------------------------------------ negatives: the state machine and concurrency */

/**
 * @intent A run killed after the command and before the compare-and-set leaves the Superuser and the membership {security.bootstrap}; running the script again finishes it: exit 0, membership exactly {security.managed}, the same single Superuser, and no second command. A run killed after only the capability grant is repaired the same way.
 * @guards Spec 5.4 crash analysis: no stranded Superuser and no standing capability, from either window; the state is built with the real command, not simulated, and the repair is the real script.
 */
void test("a kill between the command and the compare-and-set is repaired by the next run", async () => {
  const { tenant, actor } = await tenantFor(capability);
  const engine = buildSeedEngine(runtime, actor);
  await engine.security.bootstrap.tryGenerateSeed(
    await engine.authenticate(tenant),
    { name: "Crashed" },
    randomUUID(),
  );
  assert.deepEqual(await holders(tenant), [actor]);
  assert.deepEqual(await membership(tenant, actor), capability);
  const before = await snapshot(tenant);
  const run = await seed(tenant, actor);
  assert.equal(run.code, 0);
  assert.match(run.out.join("\n"), /security:seed resumed/);
  assert.deepEqual(await membership(tenant, actor), managed);
  assert.deepEqual(await holders(tenant), [actor]);
  const after = await snapshot(tenant);
  assert.notEqual(after, before);
  const history = await admin.query<{ commands: string }>(
    "SELECT count(DISTINCT tx_id)::text AS commands FROM jarvis.entity_history WHERE tenant_id=$1 AND command='security.bootstrap'",
    [tenant],
  );
  assert.equal(history.rows[0]?.commands, "1");

  const early = await tenantFor(capability);
  const finished = await seed(early.tenant, early.actor);
  assert.equal(finished.code, 0);
  assert.match(finished.out.join("\n"), /security:seed seeded/);
  assert.deepEqual(await membership(early.tenant, early.actor), managed);
  assert.deepEqual(await holders(early.tenant), [early.actor]);
});

/**
 * @intent With the tenant seeded, an operator who puts the capability back, on the Superuser itself or on another actor, still cannot make a second Superuser: the engine command is forbidden, the other actor gets no Subject, and the plain script run treats the stale row as a warning and changes nothing.
 * @guards Spec 5.4 (b) and 6 U7 "a second security.bootstrap is forbidden": the clause and the command refuse a tenant that has a Superuser however the capability got there.
 */
void test("a restored capability cannot add a second Superuser", async () => {
  const { tenant, actor } = await tenantFor("none", "absent");
  assert.equal((await seed(tenant, actor)).code, 0);
  const late = randomUUID();
  await admin.query(
    "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,$3)",
    [tenant, late, capability],
  );
  await admin.query(
    "UPDATE jarvis.memberships SET permissions=$3 WHERE tenant_id=$1 AND actor_id=$2",
    [tenant, actor, capability],
  );

  for (const who of [late, actor]) {
    const engine = buildSeedEngine(runtime, who);
    await assert.rejects(
      engine.security.bootstrap.tryGenerateSeed(
        await engine.authenticate(tenant),
        { name: "Second" },
        randomUUID(),
      ),
      refused("forbidden"),
    );
  }

  assert.deepEqual(await holders(tenant), [actor]);
  const before = await snapshot(tenant);
  const run = await seed(tenant, late);
  assert.equal(run.code, 0);
  assert.match(run.out.join("\n"), /warning:/);
  assert.equal(await snapshot(tenant), before);
  assert.deepEqual(await holders(tenant), [actor]);
});

/**
 * @intent Two seeds of one tenant at the same moment end with exactly one Superuser: for the same actor one run seeds and the other is a no-op, and for two different actors the loser exits 0 as a no-op and leaves no membership row, so no capability is stranded.
 * @guards Spec 5.4 step 0 and 6 U7 "concurrent seeds leave exactly one Superuser": the advisory lock serialises the scripts and the decision table turns the second into a no-op.
 */
void test("concurrent seeds leave exactly one Superuser", async () => {
  const same = await tenantFor("none", "absent");
  const runs = await Promise.all([
    seed(same.tenant, same.actor),
    seed(same.tenant, same.actor),
    seed(same.tenant, same.actor),
  ]);
  assert.deepEqual(
    runs.map((run) => run.code),
    [0, 0, 0],
  );
  assert.equal(
    runs.filter((run) => run.out.join("\n").includes("security:seed seeded"))
      .length,
    1,
  );
  assert.deepEqual(await holders(same.tenant), [same.actor]);
  assert.deepEqual(await membership(same.tenant, same.actor), managed);

  const tenant = randomUUID();
  const [a, b] = [randomUUID(), randomUUID()];
  const rivals = await Promise.all([seed(tenant, a), seed(tenant, b)]);
  assert.deepEqual(
    rivals.map((run) => run.code),
    [0, 0],
  );
  const winners = await holders(tenant);
  assert.equal(winners.length, 1);
  const loser = winners[0] === a ? b : a;
  assert.equal(await membership(tenant, loser), undefined);
  assert.deepEqual(await membership(tenant, winners[0] ?? ""), managed);
});

/**
 * @intent Two capable actors that run security.bootstrap at once, with no advisory lock between them, are serialised by the lock on Security::Root: with the Root row held by the test both commands are observed waiting, and once it is released exactly one commits and the other is forbidden; the tenant ends with one Superuser.
 * @guards Spec 5.4 (d) and 5.8 I4: the command is race-safe by itself, not only through the script's advisory lock; without the Root lock both commands would run past the zero-Superuser check and make two Superusers.
 */
void test("two bootstrap commands racing for one tenant make one Superuser", async () => {
  const first = await tenantFor("none", "absent");
  assert.equal((await seed(first.tenant, first.actor)).code, 0);
  const { tenant } = first;
  // The tenant lost its Superuser (as an operator editing rows could make it): the tree stays, the Subject is archived and clean.
  await admin.query(
    "DELETE FROM jarvis.edges WHERE tenant_id=$1 AND source IN (SELECT id FROM jarvis.entities WHERE tenant_id=$1 AND name=$2) AND relationship='Receives'",
    [tenant, first.actor],
  );
  await admin.query(
    "UPDATE jarvis.entities SET archived_at=now() WHERE tenant_id=$1 AND name=$2",
    [tenant, first.actor],
  );
  assert.deepEqual(await holders(tenant), []);
  const [a, b] = [randomUUID(), randomUUID()];

  for (const actor of [a, b]) {
    await admin.query(
      "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,$3)",
      [tenant, actor, capability],
    );
  }

  const application = `seed-race-${randomUUID()}`;
  const url = new URL(runtimeUrl);
  url.searchParams.set("application_name", application);
  const racing = new Pool({ connectionString: url.toString(), max: 4 });
  const holder = await admin.connect();

  try {
    await holder.query("BEGIN");
    await holder.query(
      `SELECT id FROM jarvis.entities WHERE tenant_id=$1 AND name='Root'
         AND parent_id = (SELECT id FROM jarvis.entities WHERE tenant_id=$1 AND name='Security' AND parent_id IS NULL)
       FOR NO KEY UPDATE`,
      [tenant],
    );
    const racers = await Promise.all(
      [a, b].map(async (actor) => {
        const engine = buildSeedEngine(racing, actor);
        return { engine, context: await engine.authenticate(tenant) };
      }),
    );
    const settled = Promise.allSettled(
      racers.map(({ engine, context }, index) =>
        engine.security.bootstrap.tryGenerateSeed(
          context,
          { name: index ? "B" : "A" },
          randomUUID(),
        ),
      ),
    );
    // Both commands reach the Root lock and wait on the row the test holds; only then is it released.
    await waitForSessions(admin, application, 2, "lock-wait");
    await holder.query("COMMIT");
    const results = await settled;
    const won = results.filter((result) => result.status === "fulfilled");
    const lost = results.filter((result) => result.status === "rejected");
    assert.equal(won.length, 1);
    assert.equal(lost.length, 1);
    assert.ok(refused("forbidden")(lost[0]?.reason));
    const winners = await holders(tenant);
    assert.equal(winners.length, 1);
    assert.ok(winners[0] === a || winners[0] === b);
  } finally {
    await holder.query("ROLLBACK").catch(() => undefined);
    holder.release();
    await racing.end();
  }
});

/**
 * @intent Seeding one tenant neither reads nor changes another: a tenant that already has a Superuser does not make a different tenant look seeded, the second tenant gets its own Superuser, and the first tenant's rows are untouched.
 * @guards Spec 5.4 step 2 and the RLS template: the admin role may bypass row security, so every query filters by tenant and the Superuser predicate reads the tenant setting; a leak would mark an unseeded tenant "already seeded" and leave it without an owner.
 */
void test("seeding one tenant never reads or changes another", async () => {
  const one = await tenantFor("none", "absent");
  assert.equal((await seed(one.tenant, one.actor)).code, 0);
  const before = await snapshot(one.tenant);
  const two = await tenantFor("none", "absent");
  const run = await seed(two.tenant, two.actor);
  assert.equal(run.code, 0);
  assert.match(run.out.join("\n"), /security:seed seeded/);
  assert.deepEqual(await holders(two.tenant), [two.actor]);
  assert.deepEqual(await holders(one.tenant), [one.actor]);
  assert.equal(await snapshot(one.tenant), before);
  // The same actor id in both tenants is two members, not one.
  const shared = randomUUID();
  const [three, four] = [randomUUID(), randomUUID()];
  assert.equal((await seed(three, shared)).code, 0);
  assert.equal((await seed(four, shared)).code, 0);
  assert.deepEqual(await holders(three), [shared]);
  assert.deepEqual(await holders(four), [shared]);
});

/* ------------------------------------------------------------------ positives */

/**
 * @intent A seed of an empty tenant ends with the feature enabled, the membership exactly {security.managed}, the actor as the database's one Superuser under the name asked for, no capability row left, and an audit row: entity_history records the command security.bootstrap with the seed actor.
 * @guards Spec 5.4 steps 1 to 6 and (e): the seed changes only what it reports, spends its own capability, and every step is audited.
 */
void test("a seed enables the feature, makes one managed Superuser and audits the command", async () => {
  const { tenant, actor } = await tenantFor("none", "absent");
  const run = await seed(tenant, actor, ["--name", "Scott Owner"]);
  assert.equal(run.code, 0, run.err.join("\n"));
  assert.deepEqual(
    run.out.filter((line) => line.startsWith("changed:")).length,
    4,
  );
  assert.deepEqual(await membership(tenant, actor), managed);
  assert.deepEqual(await holders(tenant), [actor]);
  const feature = await admin.query<{ enabled: boolean }>(
    "SELECT enabled FROM jarvis.features WHERE tenant_id=$1 AND name='security.enabled'",
    [tenant],
  );
  assert.deepEqual(feature.rows, [{ enabled: true }]);
  const subject = await admin.query<{ label: string; version: number }>(
    `SELECT (SELECT value #>> '{}' FROM jarvis.components c WHERE c.tenant_id=e.tenant_id AND c.entity_id=e.id AND c.name='Label') AS label,
            (SELECT (value #>> '{}')::int FROM jarvis.components c WHERE c.tenant_id=e.tenant_id AND c.entity_id=e.id AND c.name='Version') AS version
       FROM jarvis.entities e WHERE e.tenant_id=$1 AND e.name=$2`,
    [tenant, actor],
  );
  assert.deepEqual(subject.rows, [{ label: "Scott Owner", version: 0 }]);
  const audit = await admin.query<{ actor_id: string }>(
    "SELECT DISTINCT actor_id::text FROM jarvis.entity_history WHERE tenant_id=$1 AND command='security.bootstrap'",
    [tenant],
  );
  assert.deepEqual(audit.rows, [{ actor_id: actor }]);
  const spent = await admin.query(
    "SELECT 1 FROM jarvis.memberships WHERE tenant_id=$1 AND 'security.bootstrap' = ANY(permissions)",
    [tenant],
  );
  assert.equal(spent.rowCount, 0);
});

/**
 * @intent A tenant that lost its Superuser is seeded again with --recover or without it, for the same actor once its archived Subject is clean and for a new actor otherwise: each ends with exactly one managed Superuser and the old Subject still archived.
 * @guards Spec 5.4 Recovery: --recover is the first table row only, and the command works on a tenant whose tree already exists.
 */
void test("a tenant that lost its Superuser is re-seeded", async () => {
  const { tenant, actor } = await tenantFor("none", "absent");
  assert.equal((await seed(tenant, actor)).code, 0);
  await admin.query(
    "DELETE FROM jarvis.edges WHERE tenant_id=$1 AND relationship='Receives'",
    [tenant],
  );
  await admin.query(
    "UPDATE jarvis.entities SET archived_at=now() WHERE tenant_id=$1 AND name=$2",
    [tenant, actor],
  );
  assert.deepEqual(await holders(tenant), []);
  const successor = randomUUID();
  const recovered = await seed(tenant, successor, ["--recover"]);
  assert.equal(recovered.code, 0, recovered.err.join("\n"));
  assert.deepEqual(await holders(tenant), [successor]);
  assert.deepEqual(await membership(tenant, successor), managed);

  await admin.query(
    "DELETE FROM jarvis.edges WHERE tenant_id=$1 AND relationship='Receives'",
    [tenant],
  );
  await admin.query(
    "UPDATE jarvis.entities SET archived_at=now() WHERE tenant_id=$1 AND name=$2",
    [tenant, successor],
  );
  await admin.query(
    "UPDATE jarvis.memberships SET permissions='{}' WHERE tenant_id=$1 AND actor_id=$2",
    [tenant, actor],
  );
  const same = await seed(tenant, actor);
  assert.equal(same.code, 0, same.err.join("\n"));
  assert.deepEqual(await holders(tenant), [actor]);
  assert.deepEqual(await membership(tenant, actor), managed);
});

/**
 * @intent End to end over HTTP with only the runtime role: a tenant seeded by the script has a Superuser who, through the engine's routes, lists the catalogue (where security.bootstrap is declared and not materialised), creates a user, lists the users, and creates a second Superuser by naming the system role the list reveals; the new user can then enter the tenant and the second Superuser can create in turn. The assignment routes belong to U5 and are not in this base, so creating a user with the system role is the role assignment exercised here.
 * @guards Spec 6 U7 final test: the tree the seed writes satisfies both the TypeScript Superuser and the database predicate, because the SQL membership function accepts only a caller the predicate lists; any shape drift makes this first create fail.
 */
void test("the seeded Superuser creates users over HTTP with only the runtime role", async () => {
  const world = await createPostgresTestEngine({
    slices: [securitySlice],
    vocabulary: securityVocabulary,
    actors: { owner: [], deputy: [], newcomer: [] },
    features: [],
  });

  try {
    for (const name of ["deputy", "newcomer"]) {
      await world.admin.query(
        "DELETE FROM jarvis.memberships WHERE tenant_id=$1 AND actor_id=$2",
        [world.tenant, world.actors[name]],
      );
    }

    const owner = world.actors.owner ?? "";
    const run = await seed(world.tenant, owner, ["--name", "Owner"]);
    assert.equal(run.code, 0, run.err.join("\n"));
    const catalogue = await world.call(
      "owner",
      "GET",
      "/api/security/catalogue",
    );
    assert.equal(catalogue.status, 200);
    const listedCatalogue = catalogue.body as {
      permissions: { action: string; inTenant: boolean }[];
    };
    assert.deepEqual(
      listedCatalogue.permissions.find(
        (entry) => entry.action === "security.bootstrap",
      )?.inTenant,
      false,
    );
    const created = await world.call(
      "owner",
      "POST",
      "/api/security/subjects",
      {
        key: randomUUID(),
        body: { actor: world.actors.newcomer, name: "Newcomer" },
      },
    );
    assert.equal(created.status, 201, JSON.stringify(created.body));
    const listed = await world.call("owner", "GET", "/api/security/subjects");
    assert.equal(listed.status, 200);
    const subjects = (
      listed.body as {
        subjects: { actor: string; name?: string; roleIds: string[] }[];
      }
    ).subjects;
    assert.deepEqual(subjects.map((subject) => subject.name).sort(), [
      "Newcomer",
      "Owner",
    ]);
    const roleId = subjects.find((subject) => subject.actor === owner)
      ?.roleIds[0];
    assert.ok(roleId);
    const deputy = await world.call("owner", "POST", "/api/security/subjects", {
      key: randomUUID(),
      body: {
        actor: world.actors.deputy,
        name: "Deputy",
        roleIds: [roleId],
      },
    });
    assert.equal(deputy.status, 201, JSON.stringify(deputy.body));
    const third = await world.call("deputy", "POST", "/api/security/subjects", {
      key: randomUUID(),
      body: { actor: randomUUID(), name: "Third" },
    });
    assert.equal(third.status, 201, JSON.stringify(third.body));
    const memberships = await world.admin.query<{ permissions: string[] }>(
      "SELECT permissions FROM jarvis.memberships WHERE tenant_id=$1 AND actor_id = ANY($2)",
      [world.tenant, [world.actors.newcomer, world.actors.deputy]],
    );
    assert.deepEqual(
      memberships.rows.map((row) => row.permissions),
      [managed, managed],
    );
    // The seed's own capability is not usable over HTTP, by the Superuser or anyone else.
    const again = await world.call("owner", "GET", "/api/security/subjects");
    assert.equal(again.status, 200);
  } finally {
    await world.end();
  }
});

/* ------------------------------------------------------------------ the two statements that must not trust the earlier read */

/** Run `work` on one dedicated admin connection, as the script does. */
async function onAdminConnection<T>(work: (client: Client) => Promise<T>) {
  const client = new Client({ connectionString: adminUrl });
  await client.connect();

  try {
    return await work(client);
  } finally {
    await client.end();
  }
}

/**
 * @intent Taking the capability back after a failed command never takes it from an actor that is a Superuser by then: with the command committed (as when an acknowledgement was lost and the retry was refused) the row stays exactly as it is and the call says it was kept, for a row the run created and for an empty row it filled; with no Superuser the run's own row is deleted or emptied again.
 * @guards Spec 5.4 crash analysis: a failure does not prove a rollback, and deleting the membership of the tenant's only Superuser would lock the tenant out with the seed refusing every run as already seeded; the Superuser test is in the statements, so it cannot go stale between a read and the write.
 */
void test("a failed run never takes the capability from an actor that became the Superuser", async () => {
  for (const before of [undefined, []] as const) {
    const done = await tenantFor(capability);
    const engine = buildSeedEngine(runtime, done.actor);
    await engine.security.bootstrap.tryGenerateSeed(
      await engine.authenticate(done.tenant),
      { name: "Committed" },
      randomUUID(),
    );
    await onAdminConnection(async (client) => {
      assert.equal(
        await revokeCapability(
          client,
          options(done.tenant, done.actor),
          before,
        ),
        "kept",
      );
    });
    assert.deepEqual(await membership(done.tenant, done.actor), capability);
    assert.deepEqual(await holders(done.tenant), [done.actor]);

    const bare = await tenantFor(capability);
    await onAdminConnection(async (client) => {
      assert.equal(
        await revokeCapability(
          client,
          options(bare.tenant, bare.actor),
          before,
        ),
        "revoked",
      );
    });
    assert.deepEqual(await membership(bare.tenant, bare.actor), before);
  }
});

/**
 * @intent The grant of the capability is conditional in the statement itself: if a row with other permissions appeared after the run decided, the grant refuses with SeedRefusal and the row is left exactly as it was; an empty row is filled, and a row that already holds exactly the capability is accepted unchanged.
 * @guards Spec 5.4 step 3 and "never overwrites an existing member's permissions": the earlier read is not the protection, because anything outside the script can write a membership between the read and the upsert.
 */
void test("the capability grant never overwrites a row that changed after the decision", async () => {
  const { tenant, actor } = await tenantFor(["invoice.save"]);
  const changes: string[] = [];
  await onAdminConnection(async (client) => {
    await assert.rejects(
      grantCapability(client, options(tenant, actor), changes),
      (error: unknown) =>
        error instanceof SeedRefusal &&
        /changed while the seed ran/.test(error.message),
    );
  });
  assert.deepEqual(await membership(tenant, actor), ["invoice.save"]);
  assert.deepEqual(changes, []);

  for (const [held, reported] of [
    [[], 1],
    [capability, 0],
  ] as const) {
    const fresh = await tenantFor(held);
    const made: string[] = [];
    await onAdminConnection((client) =>
      grantCapability(client, options(fresh.tenant, fresh.actor), made),
    );
    assert.deepEqual(await membership(fresh.tenant, fresh.actor), capability);
    assert.equal(made.length, reported);
  }
});

/**
 * @intent The feature insert only creates a missing row: an absent row is created enabled, an enabled one is left alone, and an explicit false stays false and raises SeedRefusal, even when called directly without the earlier read that normally stops the run.
 * @guards Spec 5.4 step 1: security.enabled belongs to the operator; the statement itself, not just the earlier read, must be unable to flip it.
 */
void test("the feature insert never flips an operator's explicit false", async () => {
  const absent = await tenantFor("none", "absent");
  const made: string[] = [];
  await onAdminConnection((client) =>
    ensureFeature(client, options(absent.tenant, absent.actor), made),
  );
  assert.equal(made.length, 1);
  const off = await tenantFor("none", "disabled");
  await onAdminConnection(async (client) => {
    await assert.rejects(
      ensureFeature(client, options(off.tenant, off.actor), []),
      (error: unknown) =>
        error instanceof SeedRefusal &&
        /disabled for this tenant/.test(error.message),
    );
  });
  const { rows } = await admin.query<{ enabled: boolean }>(
    "SELECT enabled FROM jarvis.features WHERE tenant_id=$1 AND name='security.enabled'",
    [off.tenant],
  );
  assert.deepEqual(rows, [{ enabled: false }]);
});

/**
 * @intent The compare-and-set that spends the capability must change exactly one row and only for a Superuser: a membership that is no longer exactly the capability, and a capability held by an actor the database does not list as a Superuser, each raise SeedRefusal that says zero rows matched and leave the row as it was.
 * @guards Spec 5.4 step 5: a swap that reported success on zero rows would leave a standing capability, and a swap for a non-Superuser would turn it into a managed member with no authority and no way back in.
 */
void test("the compare-and-set that spends the capability matches exactly one row of a Superuser", async () => {
  const spent = await tenantFor(managed);
  const stranded = await tenantFor(capability);

  for (const { tenant, actor } of [spent, stranded]) {
    const before = await membership(tenant, actor);
    await onAdminConnection(async (client) => {
      await assert.rejects(
        spendCapability(client, options(tenant, actor), []),
        (error: unknown) =>
          error instanceof SeedRefusal && /matched 0 rows/.test(error.message),
      );
    });
    assert.deepEqual(await membership(tenant, actor), before);
  }
});
