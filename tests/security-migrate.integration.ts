import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { resolve } from "node:path";
import { after, test } from "node:test";
import { migrateTenant } from "../src/cli/migrate";
import type { SecurityRules } from "../src/contracts/security";
import {
  addCohort,
  admin,
  asSuperuser,
  closePools,
  componentsOf,
  exists,
  legacyTenant,
  managed,
  membership,
  migrate,
  orderedTenant,
  readJson,
  reportPath,
  snapshot,
  urls,
} from "./security-migrate-fixture";
import type { Run } from "./security-migrate-fixture";

after(closePools);

const script = resolve(__dirname, "../src/cli/migrate-cli.js");
const read = "security.preview";
const save = "security.users.save";
const configure = "security.configure";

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
function spawnScript(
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

const rule = (
  key: string,
  then: "include" | "exclude",
): SecurityRules[number] => ({
  key,
  when: "all",
  criteria: [{ field: "department", operator: "equals", value: key }],
  then,
});

/* ------------------------------------------------------------------ negatives: before anything is connected to */

/**
 * @intent Without JARVIS_ADMIN_URL the compiled script exits 2 naming the variable, and so does an apply without a report file, an unknown option and the runtime URL given as the admin URL; none of them opens a connection to a live listener the runtime URL points at.
 * @guards D-2 and D-50 (spec 6 U10): the tool runs on the admin credential only and fails at the door; the connection counter turns "before connecting" from a promise into an observation.
 */
void test("the script fails before connecting without an admin URL or a report", async () => {
  const bait = await listener();
  const url = `postgres://jarvis_runtime:x@127.0.0.1:${bait.port}/jarvis`;
  const tenant = randomUUID();

  try {
    const cases: [string[], NodeJS.ProcessEnv, RegExp][] = [
      [
        ["--tenant", tenant],
        { JARVIS_RUNTIME_URL: url },
        /JARVIS_ADMIN_URL is required/,
      ],
      [
        ["--rollback", "x.json"],
        { JARVIS_RUNTIME_URL: url },
        /JARVIS_ADMIN_URL is required/,
      ],
      [
        ["--tenant", tenant, "--apply"],
        {
          JARVIS_ADMIN_URL: url.replace("jarvis_runtime", "postgres"),
          JARVIS_RUNTIME_URL: url,
        },
        /--apply needs --report/,
      ],
      [
        ["--tenant", tenant, "--force"],
        {
          JARVIS_ADMIN_URL: url.replace("jarvis_runtime", "postgres"),
          JARVIS_RUNTIME_URL: url,
        },
        /force/,
      ],
      [
        ["--tenant", tenant],
        { JARVIS_ADMIN_URL: url, JARVIS_RUNTIME_URL: url },
        /same role and database/,
      ],
    ];

    for (const [args, environment, expected] of cases) {
      const run = await spawnScript(args, environment);
      assert.equal(run.code, 2, run.out.join() + run.err.join());
      assert.match(run.err.join(), expected);
    }

    assert.equal(bait.connections(), 0);
  } finally {
    await bait.close();
  }
});

/* ------------------------------------------------------------------ negatives: what blocks, and what is never written */

/**
 * @intent A dry run, with and without a report file, changes no row of the tenant in any table and no row of another tenant; it prints the roles and the actors it would move and exits 0, and the report it writes is a dry-run report that lists each previous array.
 * @guards Spec 6 U10: dry-run is the default and writes nothing; the snapshot of every table the tool could touch is what proves it.
 */
void test("a dry run writes nothing to the database", async () => {
  const world = await legacyTenant({ one: [save, read], two: [read] });
  const other = await legacyTenant({ stranger: [read] });
  const before = [await snapshot(world.tenant), await snapshot(other.tenant)];
  const bare = await migrate(["--tenant", world.tenant]);
  assert.equal(bare.code, 0, bare.err.join("\n"));
  const path = await reportPath();
  const filed = await migrate(["--tenant", world.tenant, "--report", path]);
  assert.equal(filed.code, 0, filed.err.join("\n"));
  assert.deepEqual(
    [await snapshot(world.tenant), await snapshot(other.tenant)],
    before,
  );
  assert.match(
    filed.out.join("\n"),
    /role: .* grants \{security\.preview, security\.users\.save\} to 1 actor/,
  );
  assert.match(filed.out.join("\n"), /dry run: nothing was changed/);
  const report = await readJson(path);
  assert.equal(report.mode, "dry-run");
  assert.deepEqual(report.actors.map((entry) => entry.previous).sort(), [
    [read],
    [save, read],
  ]);
  assert.deepEqual(await membership(world.tenant, world.actors.one ?? ""), [
    save,
    read,
  ]);
});

/**
 * @intent A tenant without a Superuser is refused: the dry run lists the blocker and exits 1, the apply exits 1, creates no report file, and neither writes a row; naming an actor that is not a managed Superuser as --actor (a legacy member, or a managed member that is no Superuser) is refused the same way.
 * @guards Spec 6 U10 and 5.4: the tool never makes a Superuser (the seed does) and needs one to act through the engine; a refusal leaves nothing behind, not even the report.
 */
void test("a tenant without a Superuser and an acting actor that is not one are refused", async () => {
  const bare = await legacyTenant({ one: [read] }, { seeded: false });
  const before = await snapshot(bare.tenant);
  const dry = await migrate(["--tenant", bare.tenant]);
  assert.equal(dry.code, 1);
  assert.match(dry.out.join("\n"), /blocked: the tenant has no Superuser/);
  const path = await reportPath();
  const applied = await migrate([
    "--tenant",
    bare.tenant,
    "--apply",
    "--report",
    path,
  ]);
  assert.equal(applied.code, 1);
  assert.match(applied.err.join(), /apply refused, nothing was written/);
  assert.equal(await exists(path), false);
  assert.equal(await snapshot(bare.tenant), before);

  const seeded = await legacyTenant({ one: [read], plain: managed });
  const seededBefore = await snapshot(seeded.tenant);

  // A legacy member and a managed member that is no Superuser: neither may be the acting actor.
  for (const asked of [seeded.actors.one, seeded.actors.plain]) {
    const run = await migrate([
      "--tenant",
      seeded.tenant,
      "--apply",
      "--report",
      await reportPath(),
      "--actor",
      asked ?? "",
    ]);
    assert.equal(run.code, 1);
    assert.match(
      run.err.join(),
      /is not an active Superuser with a security\.managed membership/,
    );
  }

  assert.equal(await snapshot(seeded.tenant), seededBefore);
});

/**
 * @intent A tenant whose security.enabled feature is off or absent is refused by dry run and apply alike, nothing is written, and the feature row is not changed.
 * @guards Spec 5.4 (the operator's flag is never flipped by a tool): the engine commands are gated by the feature, and enabling it is the operator's decision, not a side effect of a migration.
 */
void test("a disabled feature is refused and left disabled", async () => {
  const world = await legacyTenant({ one: [read] });
  await admin.query(
    "UPDATE jarvis.features SET enabled=false WHERE tenant_id=$1 AND name='security.enabled'",
    [world.tenant],
  );
  const before = await snapshot(world.tenant);
  const path = await reportPath();

  for (const args of [[], ["--apply", "--report", path]]) {
    const run = await migrate(["--tenant", world.tenant, ...args]);
    assert.equal(run.code, 1);
    assert.match(run.err.join(), /security\.enabled is disabled/);
  }

  assert.equal(await exists(path), false);
  assert.equal(await snapshot(world.tenant), before);
});

/**
 * @intent An actor holding a permission no slice declares, and an actor holding the seed capability, each block the whole apply: exit 1 with the actor and the permission named, no report file, no role, no Subject, and not even the blameless actors beside them are moved.
 * @guards Spec 6 U10, an actor whose permissions would be lost is reported and blocks apply; D-51: no role carries security.bootstrap; D-62: one blocker blocks all, so a half-migrated tenant is not made by a refusal.
 */
void test("an actor whose permissions would be lost blocks the whole apply", async () => {
  for (const lost of ["legacy.unknown", "security.bootstrap"]) {
    const world = await legacyTenant({ fine: [read], doomed: [read, lost] });
    const before = await snapshot(world.tenant);
    const dry = await migrate(["--tenant", world.tenant]);
    assert.equal(dry.code, 1);
    assert.match(
      dry.out.join("\n"),
      new RegExp(
        `blocked: ${world.actors.doomed}.*${lost.replace(".", "\\.")}`,
      ),
    );
    const path = await reportPath();
    const run = await migrate([
      "--tenant",
      world.tenant,
      "--apply",
      "--report",
      path,
    ]);
    assert.equal(run.code, 1);
    assert.match(run.err.join(), /apply refused, nothing was written/);
    assert.equal(await exists(path), false);
    assert.equal(await snapshot(world.tenant), before);
    assert.deepEqual(await membership(world.tenant, world.actors.fine ?? ""), [
      read,
    ]);
  }
});

/**
 * @intent A report path that already exists makes a dry run with --report and an apply refuse with a message naming the file, leave its content byte for byte and write no row.
 * @guards D-61: a second run must never replace the first run's previous arrays with the marker; the exclusive create is the only protection of the rollback data.
 */
void test("an existing report file is never overwritten", async () => {
  const world = await legacyTenant({ one: [read] });
  const path = await reportPath();
  await writeFile(path, "keep me");
  const before = await snapshot(world.tenant);

  for (const args of [
    ["--report", path],
    ["--apply", "--report", path],
  ]) {
    const run = await migrate(["--tenant", world.tenant, ...args]);
    assert.equal(run.code, 1);
    assert.match(run.err.join(), /already exists and is never overwritten/);
  }

  assert.equal(await readFile(path, "utf8"), "keep me");
  assert.equal(await snapshot(world.tenant), before);
});

/**
 * @intent A Subject that already holds a role the legacy array does not give, a suspended Subject, and a Superuser Subject whose membership is a legacy array (which also cannot be the acting Superuser) are each not moved: the first is reported as a gain and left on its array while the others are blocked before any write, and in no case does a membership become the marker.
 * @guards Spec 5.9 and D-41: a legacy actor may already have a Subject (the create command keeps its array); flipping must never broaden or narrow what it may do, so the engine's answer must equal the array before the marker is written.
 */
void test("a flip that would change what an actor may do is refused", async () => {
  const gain = await legacyTenant({ plain: [read], extra: [read] });
  const root = await asSuperuser(gain);
  const role = await root.security.roles.tryRegister(
    root.context,
    { name: "Editor" },
    randomUUID(),
  );
  await root.security.roles.trySave(
    root.context,
    { roleId: role.id, version: 0, actions: [configure] },
    randomUUID(),
  );
  await root.security.subjects.trySave(
    root.context,
    { actor: gain.actors.extra ?? "", name: "Extra", roleIds: [role.id] },
    randomUUID(),
  );
  const path = await reportPath();
  const run = await migrate([
    "--tenant",
    gain.tenant,
    "--apply",
    "--report",
    path,
  ]);
  assert.equal(run.code, 1, run.err.join("\n"));
  assert.deepEqual(
    await membership(gain.tenant, gain.actors.plain ?? ""),
    managed,
  );
  assert.deepEqual(await membership(gain.tenant, gain.actors.extra ?? ""), [
    read,
  ]);
  const failed = (await readJson(path)).actors.find(
    (entry) => entry.actor === gain.actors.extra,
  );
  assert.equal(failed?.status, "failed");
  assert.match(failed?.note ?? "", /gains: security\.configure/);

  const suspended = await legacyTenant({ one: [read] });
  const sus = await asSuperuser(suspended);
  await sus.security.subjects.trySave(
    sus.context,
    { actor: suspended.actors.one ?? "", name: "S" },
    randomUUID(),
  );
  await sus.security.subjects.trySuspend(
    sus.context,
    { actor: suspended.actors.one ?? "", version: 0, suspended: true },
    randomUUID(),
  );
  const rooted = await legacyTenant({ boss: [read] });
  const top = await asSuperuser(rooted);
  const holder = (
    await top.security.subjects.tryQuery(top.context)
  ).subjects.find((entry) => entry.actor === rooted.superuser);
  await top.security.subjects.trySave(
    top.context,
    {
      actor: rooted.actors.boss ?? "",
      name: "Boss",
      roleIds: [...(holder?.roleIds ?? [])],
    },
    randomUUID(),
  );

  for (const [world, expected, actor] of [
    [suspended, /suspended/, suspended.actors.one],
    [rooted, /Superuser Subject/, rooted.actors.boss],
  ] as const) {
    const before = await snapshot(world.tenant);
    const refused = await migrate([
      "--tenant",
      world.tenant,
      "--apply",
      "--report",
      await reportPath(),
    ]);
    assert.equal(refused.code, 1);
    assert.match(refused.err.join(), expected);
    assert.equal(await snapshot(world.tenant), before);
    assert.deepEqual(await membership(world.tenant, actor ?? ""), [read]);
  }

  // A Superuser whose membership is still a legacy array cannot act through the engine, whatever else blocks.
  const acting = await migrate([
    "--tenant",
    rooted.tenant,
    "--actor",
    rooted.actors.boss ?? "",
  ]);
  assert.equal(acting.code, 1);
  assert.match(
    acting.out.join("\n"),
    /is not an active Superuser with a security\.managed membership/,
  );
});

/**
 * @intent A cohort whose chain puts an include before an exclude is reported by the dry run and by the apply, as a warning that does not block, and after the apply its stored rules and version are exactly as they were: the tool never rewrites a chain.
 * @guards Spec 5.6 and 6 U10, a rule chain that depends on synapse position order is reported, not guessed; D-63: the report is the whole of the tool's answer to such a chain.
 */
void test("an order-dependent rule chain is reported and left untouched", async () => {
  const world = await legacyTenant({ one: [read] });
  const cohort = await addCohort(world, [
    rule("Sales", "include"),
    rule("Contractors", "exclude"),
  ]);
  const calm = await addCohort(world, [
    rule("Ops", "exclude"),
    rule("Sales", "include"),
  ]);
  const before = [
    await componentsOf(world.tenant, cohort),
    await componentsOf(world.tenant, calm),
  ];
  const dry = await migrate(["--tenant", world.tenant]);
  assert.equal(dry.code, 0, dry.err.join("\n"));
  assert.match(
    dry.out.join("\n"),
    new RegExp(
      `warning: cohort ${cohort}: include rule Sales comes before exclude rule Contractors`,
    ),
  );
  assert.equal(dry.out.join("\n").includes(calm), false);
  const path = await reportPath();
  const run = await migrate([
    "--tenant",
    world.tenant,
    "--apply",
    "--report",
    path,
  ]);
  assert.equal(run.code, 0, run.err.join("\n"));
  assert.deepEqual(
    (await readJson(path)).findings.map((finding) => finding.cohortId),
    [cohort],
  );
  assert.deepEqual(
    [
      await componentsOf(world.tenant, cohort),
      await componentsOf(world.tenant, calm),
    ],
    before,
  );
  assert.deepEqual(
    await membership(world.tenant, world.actors.one ?? ""),
    managed,
  );
});

/**
 * @intent A membership that an operator changes between the plan and the flip is not overwritten: the flip matches no row, the actor ends `failed` with a note that the membership changed and keeps the operator's array, the actors beside it are still moved, and the run is incomplete.
 * @guards D-62: the flip is a compare-and-set on the array the plan read, so a concurrent admin edit is never lost and a tenant is never moved on stale information.
 */
void test("a membership changed during the run is not overwritten", async () => {
  const world = await orderedTenant([[read], [read, save]]);
  const [first, second] = world.ids;
  const path = await reportPath();
  const summary = await migrateTenant(
    { mode: "apply", tenant: world.tenant, report: path },
    urls,
    async ({ step, actor }) => {
      if (step === "flip" && actor === first) {
        await admin.query(
          "UPDATE jarvis.memberships SET permissions=$3 WHERE tenant_id=$1 AND actor_id=$2",
          [world.tenant, first, [configure]],
        );
      }
    },
  );
  assert.equal(summary.result, "incomplete");
  assert.deepEqual(await membership(world.tenant, first ?? ""), [configure]);
  assert.deepEqual(await membership(world.tenant, second ?? ""), managed);
  const entry = (await readJson(path)).actors.find(
    (row) => row.actor === first,
  );
  assert.equal(entry?.status, "failed");
  assert.match(entry?.note ?? "", /membership changed while the tool ran/);
});

/* ------------------------------------------------------------------ negatives: rollback */

/**
 * @intent A rollback refuses a report of another tenant, a dry-run report, a report whose previous array holds the marker or the seed capability, and a file that is not a report; each writes nothing to the database and an actor that was migrated stays migrated.
 * @guards D-61: a rollback writes the report's arrays into memberships, so the report is parsed strictly and checked against the tenant it is run for; a tampered report must not become a grant.
 */
void test("a rollback refuses a report it cannot trust", async () => {
  const world = await legacyTenant({ one: [read] });
  const path = await reportPath();
  assert.equal(
    (await migrate(["--tenant", world.tenant, "--apply", "--report", path]))
      .code,
    0,
  );
  const before = await snapshot(world.tenant);

  const refused = async (file: string, args: string[], expected: RegExp) => {
    const run = await migrate(["--rollback", file, ...args]);
    assert.equal(run.code, 1);
    assert.match(run.err.join(), expected);
    assert.equal(await snapshot(world.tenant), before);
  };

  await refused(path, ["--tenant", randomUUID()], /is for tenant/);
  const dry = await reportPath();
  await migrate(["--tenant", world.tenant, "--report", dry]);
  await refused(dry, [], /is a dry run/);
  const tampered = JSON.parse(await readFile(path, "utf8")) as {
    actors: { previous: string[] }[];
  };
  tampered.actors[0]?.previous.push("security.managed");
  const forged = await reportPath();
  await writeFile(forged, JSON.stringify(tampered));
  await refused(forged, [], /not a valid security-migrate-managed report/);
  tampered.actors[0]?.previous.splice(-1, 1, "security.bootstrap");
  await writeFile(forged.replace(".json", "-b.json"), JSON.stringify(tampered));
  await refused(forged.replace(".json", "-b.json"), [], /not a valid/);
  await writeFile(forged.replace(".json", "-c.json"), "not json");
  await refused(forged.replace(".json", "-c.json"), [], /not JSON/);
  await refused(
    forged.replace(".json", "-missing.json"),
    [],
    /cannot roll back/,
  );
  assert.deepEqual(
    await membership(world.tenant, world.actors.one ?? ""),
    managed,
  );
});

/**
 * @intent A rollback restores only an actor the report says it moved and only while the row is still exactly the marker: a row changed since is left as it is, an offboarded actor's missing row is not re-created, and an actor whose report entry says it was never moved stays managed even though its row holds the marker.
 * @guards D-61 and spec 5.5: rollback is UPDATE-only compare-and-set, so it can neither re-admit an offboarded actor nor undo a later change nor take access from an actor the migration never touched.
 */
void test("a rollback touches only what the report moved and only while it is still the marker", async () => {
  const world = await legacyTenant({
    moved: [read],
    changed: [read, save],
    gone: [read],
    stranger: [save],
  });
  const path = await reportPath();
  assert.equal(
    (await migrate(["--tenant", world.tenant, "--apply", "--report", path]))
      .code,
    0,
  );
  await admin.query(
    "UPDATE jarvis.memberships SET permissions=$3 WHERE tenant_id=$1 AND actor_id=$2",
    [world.tenant, world.actors.changed, [configure]],
  );
  await admin.query(
    "DELETE FROM jarvis.memberships WHERE tenant_id=$1 AND actor_id=$2",
    [world.tenant, world.actors.gone],
  );
  const report = await readJson(path);

  for (const entry of report.actors) {
    if (entry.actor === world.actors.stranger) {
      entry.status = "planned";
    }
  }

  const edited = await reportPath();
  await writeFile(edited, JSON.stringify(report));
  const run = await migrate(["--rollback", edited]);
  assert.equal(run.code, 1);
  assert.deepEqual(await membership(world.tenant, world.actors.moved ?? ""), [
    read,
  ]);
  assert.deepEqual(await membership(world.tenant, world.actors.changed ?? ""), [
    configure,
  ]);
  assert.equal(
    await membership(world.tenant, world.actors.gone ?? ""),
    undefined,
  );
  assert.deepEqual(
    await membership(world.tenant, world.actors.stranger ?? ""),
    managed,
  );
  assert.match(
    run.out.join("\n"),
    /skipped: .* has no membership row any more/,
  );
  assert.match(
    run.out.join("\n"),
    new RegExp(
      `skipped: ${world.actors.changed} holds \\{security\\.configure\\} now`,
    ),
  );
});

/* ------------------------------------------------------------------ positives */

/**
 * @intent A legacy tenant of three actors and two distinct arrays, applied, ends with every actor's resolved permissions equal to its old array (explain), every membership exactly {security.managed}, two roles and three Subjects, a complete report holding each previous array, and another tenant's rows untouched, including members that share an actor id and array (or the marker) with this tenant's; a rollback then restores every array exactly as it was, in its stored order and with its duplicate, and a second rollback changes nothing and exits 0.
 * @guards Spec 6 U10 end to end and 5.9: the flip follows the equivalent roles and Subjects, the report is sufficient to undo it, and the tool is bound to one tenant.
 */
void test("a legacy tenant moves to managed access and rolls back exactly", async () => {
  const world = await legacyTenant({
    first: [save, read],
    second: [read, save, read],
    third: [read],
  });
  const other = await legacyTenant({ stranger: [read] });
  // The same actor ids in another tenant: one on the same legacy array, one already managed. Both must survive the apply and the rollback.
  await admin.query(
    "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,$3), ($1,$4,$5)",
    [
      other.tenant,
      world.actors.first,
      [save, read],
      world.actors.third,
      managed,
    ],
  );
  const otherBefore = await snapshot(other.tenant);
  const path = await reportPath();
  const run = await migrate([
    "--tenant",
    world.tenant,
    "--apply",
    "--report",
    path,
  ]);
  assert.equal(run.code, 0, run.err.join("\n"));
  assert.match(run.out.join("\n"), /security:migrate-managed complete/);

  const root = await asSuperuser(world);
  const expected = {
    first: [read, save],
    second: [read, save],
    third: [read],
  };

  for (const [name, actor] of Object.entries(world.actors)) {
    assert.deepEqual(await membership(world.tenant, actor), managed);
    assert.deepEqual(
      await root.resolved(actor),
      expected[name as keyof typeof expected],
    );
  }

  const subjects = (await root.security.subjects.tryQuery(root.context))
    .subjects;
  const roleIds = new Set(
    subjects
      .filter((entry) => Object.values(world.actors).includes(entry.actor))
      .flatMap((entry) => entry.roleIds),
  );
  assert.equal(roleIds.size, 2);
  assert.equal(
    Object.values(world.actors).filter((actor) =>
      subjects.some((entry) => entry.actor === actor),
    ).length,
    3,
  );
  const report = await readJson(path);
  assert.equal(report.state, "complete");
  assert.deepEqual(
    report.actors.map((entry) => entry.status),
    ["flipped", "flipped", "flipped"],
  );
  assert.deepEqual(
    report.roles.map((entry) => !!entry.roleId),
    [true, true],
  );
  assert.equal(await snapshot(other.tenant), otherBefore);

  const back = await migrate(["--rollback", path]);
  assert.equal(back.code, 0, back.err.join("\n"));
  assert.deepEqual(await membership(world.tenant, world.actors.first ?? ""), [
    save,
    read,
  ]);
  assert.deepEqual(await membership(world.tenant, world.actors.second ?? ""), [
    read,
    save,
    read,
  ]);
  assert.deepEqual(await membership(world.tenant, world.actors.third ?? ""), [
    read,
  ]);
  const again = await migrate(["--rollback", path]);
  assert.equal(again.code, 0, again.err.join("\n"));
  assert.match(again.out.join("\n"), /rolled back 0 actor/);
  assert.equal(await snapshot(other.tenant), otherBefore);
});

/**
 * @intent An empty array gets a Subject and no role and is moved, a row holding the marker beside another permission is left exactly as it is and is not in the report, and applying to a tenant with nothing legacy left completes with nothing to do.
 * @guards D-60: an empty array has nothing to carry and a managed row's array is never consulted, so neither needs a role and neither is rewritten.
 */
void test("an empty array and an already managed row are handled without a role", async () => {
  const world = await legacyTenant({
    empty: [],
    mixed: ["security.managed", read],
  });
  const path = await reportPath();
  const run = await migrate([
    "--tenant",
    world.tenant,
    "--apply",
    "--report",
    path,
  ]);
  assert.equal(run.code, 0, run.err.join("\n"));
  assert.deepEqual(
    await membership(world.tenant, world.actors.empty ?? ""),
    managed,
  );
  assert.deepEqual(await membership(world.tenant, world.actors.mixed ?? ""), [
    "security.managed",
    read,
  ]);
  const root = await asSuperuser(world);
  assert.deepEqual(await root.resolved(world.actors.empty ?? ""), []);
  const report = await readJson(path);
  assert.deepEqual(report.roles, []);
  assert.deepEqual(
    report.actors.map((entry) => entry.actor),
    [world.actors.empty],
  );
  const again = await migrate([
    "--tenant",
    world.tenant,
    "--apply",
    "--report",
    await reportPath(),
  ]);
  assert.equal(again.code, 0, again.err.join("\n"));
  assert.match(again.out.join("\n"), /already managed: 3 actor/);
});

/**
 * @intent A run interrupted after one actor was moved leaves that actor moved and the next unmoved; running again with a new report finishes the rest with the same two roles (no role is made twice), and rolling back the first report restores every actor that run planned and moved while the second report restores the one it moved.
 * @guards D-61: re-run safety of an apply that died between commits; the roles are found again through their idempotency keys, a report is never reused, and each report is enough to undo its own run.
 */
void test("an interrupted apply is finished by a second run without duplicate roles", async () => {
  const world = await orderedTenant([[save, read], [read, save], [read]]);
  const [first, second, third] = world.ids;
  const firstReport = await reportPath();
  await assert.rejects(
    migrateTenant(
      { mode: "apply", tenant: world.tenant, report: firstReport },
      urls,
      ({ step, actor }) => {
        if (step === "flip" && actor === second) {
          throw new Error("killed");
        }
      },
    ),
    /killed/,
  );
  assert.deepEqual(await membership(world.tenant, first ?? ""), managed);
  assert.deepEqual(await membership(world.tenant, second ?? ""), [read, save]);
  const crashed = await readJson(firstReport);
  assert.equal(crashed.state, "applying");
  assert.deepEqual(
    crashed.actors.map((entry) => entry.status),
    ["flipped", "flipping", "planned"],
  );

  const next = await reportPath();
  const run = await migrate([
    "--tenant",
    world.tenant,
    "--apply",
    "--report",
    next,
  ]);
  assert.equal(run.code, 0, run.err.join("\n"));
  const root = await asSuperuser(world);
  const subjects = (await root.security.subjects.tryQuery(root.context))
    .subjects;
  const roleIds = new Set(
    subjects
      .filter((entry) => world.ids.includes(entry.actor))
      .flatMap((entry) => entry.roleIds),
  );
  assert.equal(roleIds.size, 2);
  assert.deepEqual(
    (await readJson(next)).actors.map((entry) => entry.actor),
    [second, third],
  );

  assert.equal((await migrate(["--rollback", firstReport])).code, 0);
  assert.deepEqual(await membership(world.tenant, first ?? ""), [save, read]);
  assert.deepEqual(await membership(world.tenant, second ?? ""), [read, save]);
  assert.deepEqual(await membership(world.tenant, third ?? ""), managed);
  assert.equal((await migrate(["--rollback", next])).code, 0);
  assert.deepEqual(await membership(world.tenant, third ?? ""), [read]);
  assert.deepEqual(await membership(world.tenant, second ?? ""), [read, save]);
});
