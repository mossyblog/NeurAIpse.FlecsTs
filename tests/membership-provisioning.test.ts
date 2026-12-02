import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import type { PoolClient } from "pg";
import { AccessError, defineSlice, InvariantError } from "../src";
import { assertStorageContract } from "../src/ecs/storage-contract";
import { membershipAdmin } from "../src/postgres/membership-admin";
import { provisionedStorage } from "../src/postgres/provisioned-storage";
import { scopedStorage } from "../src/postgres/storage";
import { securitySlice } from "../src/security";
import { createTestEngine } from "../src/testing";
import type { TestWorld } from "../src/testing";
import {
  assertForbidden,
  probePermission,
  provisioningApi,
  provisioningFeature,
  provisioningSlice,
  runHolderScenario,
  runRoleVariants,
  runStagedScenario,
  scenarioNames,
} from "./membership-provisioning-fixture";

/** A fresh in-memory world whose actors are the scenario's, each allowed to run the probe commands. */
function memoryWorld(
  names: readonly string[] = scenarioNames,
): Promise<TestWorld> {
  return Promise.resolve(
    createTestEngine({
      slices: [provisioningSlice],
      actors: Object.fromEntries(names.map((name) => [name, "all"])),
      features: "all",
    }),
  );
}

/**
 * @intent Only the slice named security may declare that it provisions memberships: a slice with any other name that sets the flag fails when the engine composes, and a slice without the flag that asks its context for the capability inside a command is refused.
 * @guards Platform-only exposure (spec §5.5, D-3): the one runtime path that changes who may enter a tenant must not be reachable from an ordinary module, whatever it declares or asks.
 */
void test("only the security slice can reach membership provisioning", async () => {
  assert.throws(
    () =>
      createTestEngine({
        slices: [
          defineSlice({
            name: "impostor",
            provisionsMembership: true,
            definitions: () => ({}),
          }),
        ],
      }),
    (error: unknown) =>
      error instanceof InvariantError &&
      /only the security slice may provision memberships/.test(error.message),
  );

  const intruder = defineSlice({
    name: "intruder",
    permissions: [{ action: probePermission, label: "Provisioning probe" }],
    definitions: () => ({}),
    guards: () => [() => true],
    setup: (ctx) => ({
      attempt: (context: Parameters<typeof ctx.command>[0]) =>
        ctx.command(
          context,
          {
            permission: probePermission,
            feature: provisioningFeature,
            command: "intruder.attempt",
            key: randomUUID(),
            input: {},
            checkInput: async () => true,
            checkResult: async () => true,
          },
          async (session) => {
            ctx.membershipAdmin(session);
            return randomUUID();
          },
        ),
    }),
  });
  const world = createTestEngine({
    slices: [intruder],
    actors: { mallory: "all" },
  });

  await assert.rejects(
    world
      .api<{ attempt(context: unknown): Promise<unknown> }>("intruder")
      .attempt(await world.as("mallory")),
    (error: unknown) =>
      error instanceof InvariantError &&
      /membership administration is platform-only/.test(error.message),
  );
});

/**
 * @intent The production security slice declares that it provisions memberships, and an engine composed from it and the application's other slices accepts the declaration.
 * @guards The platform-only exposure is wired to the slice that is allowed to use it (D-33): without the flag U4's first command would fail at run time with "platform-only".
 */
void test("the production security slice is the one that provisions memberships", () => {
  assert.equal(securitySlice.provisionsMembership, true);
  assert.doesNotThrow(() => createTestEngine({ slices: [securitySlice] }));
});

/**
 * @intent Even the security slice cannot reach membership provisioning from a read: the capability exists only for a writable Session, and a read scope has none.
 * @guards The capability is offered to a command's execute scope only; checkInput, checkResult and reads see no way to change a membership.
 */
void test("a read scope has no membership provisioning", async () => {
  const world = await memoryWorld(["holder"]);
  await assert.rejects(
    provisioningApi(world).fromRead(await world.as("holder")),
    (error: unknown) =>
      error instanceof InvariantError &&
      /membership administration needs a command/.test(error.message),
  );
});

/**
 * @intent In the in-memory store every Subject that fails one condition of the Superuser predicate is refused by add and remove and leaves no membership change, a holder can add and remove, add and remove report whether they changed anything, a holder cannot remove its own membership, and the holder list names exactly the holders.
 * @guards The Double's independent copy of the predicate (D-3), pinned against the SQL by the same scenario in membership-provisioning.integration.ts: suspended, state-less, expiring, disabled, choice, manual-with-choice, wrong-role, untagged and archived Subjects never provision.
 */
void test("the in-memory predicate refuses every non-holder and serves a holder", async () => {
  await runHolderScenario(await memoryWorld());
});

/**
 * @intent A Superuser role that is missing its System or Role tag, an archived Role or Subject container, or an archived Security root leaves no holder, so its would-be holder is refused.
 * @guards The predicate anchors on the system role's exact shape (D-1): an impostor role at the same path, or a retired container, must not confer Superuser.
 */
void test("a role or container that is not the live system role confers nothing", async () => {
  await runRoleVariants(() => memoryWorld(["holder"]));
});

/**
 * @intent The caller's Superuser status is read after the command's own staged writes are applied: a caller who becomes a holder earlier in the same command can provision, and one demoted earlier in the same command is refused and the command rolls back.
 * @guards The flush-before-call rule of the capability (D-33, I4): a check against rows the command has not yet written would let a demoted Superuser provision, or refuse one the command just made.
 */
void test("staged writes count toward the caller's Superuser status", async () => {
  await runStagedScenario(await memoryWorld(["holder"]));
});

/**
 * @intent A command that adds a membership and then fails leaves no membership behind, so the next add of the same actor reports that it changed something.
 * @guards Atomicity (D-3, I10): the membership write shares the command's transaction and rolls back with it.
 */
void test("a failed command leaves no membership row", async () => {
  const world = await memoryWorld(["holder"]);
  const api = provisioningApi(world);
  const holder = await world.as("holder");
  const newcomer = randomUUID();
  await api.seed(holder, [
    { actor: world.actors.holder ?? "", state: "active" },
  ]);
  await assert.rejects(api.addThenFail(holder, newcomer), /command failed/);
  assert.equal(await api.add(holder, newcomer), true);
  assert.equal(await api.add(holder, newcomer), false);
});

/**
 * @intent A malformed actor id is rejected before storage is asked, and a Subject whose name is not an actor id never appears in the holder list or breaks it.
 * @guards Fail closed on garbage: the capability validates its argument, and a stray entity under Security::Subject cannot become a holder or poison the list.
 */
void test("a malformed actor id is rejected and a junk Subject name is ignored", async () => {
  const world = await memoryWorld(["holder"]);
  const api = provisioningApi(world);
  const holder = await world.as("holder");
  await api.seed(holder, [
    { actor: world.actors.holder ?? "", state: "active" },
    { actor: randomUUID(), state: "active", name: "not-an-actor" },
  ]);
  await assert.rejects(api.add(holder, "not-a-uuid"), /Invalid UUID|uuid/i);
  assert.deepEqual(await api.superusers(holder), [world.actors.holder]);
});

/**
 * @intent Storage-level refusals surface as the stable forbidden error: a non-holder that gets as far as storage is refused with code forbidden, not a raw database or internal error.
 * @guards The error contract of the capability: callers map one code, and nothing about the predicate leaks.
 */
void test("a refusal is the forbidden access error", async () => {
  const world = await memoryWorld(["holder", "outsider"]);
  const api = provisioningApi(world);
  await api.seed(await world.as("outsider"), [
    { actor: world.actors.holder ?? "", state: "active" },
    { actor: world.actors.outsider ?? "", state: "active", receives: "none" },
  ]);
  await assertForbidden(
    api.add(await world.as("outsider"), randomUUID()),
    "outsider",
  );
});

/**
 * @intent The Postgres scoped storage declares membershipAdmin only when the scope asks for provisioning (a command's execute scope), the declared capability meets the storage contract, and an escaped reference stops working with the scope.
 * @guards Least exposure: ordinary transactions, feature reads and policy resolution never carry the capability, and a leaked handle cannot outlive its command.
 */
void test("Postgres scoped storage offers membershipAdmin only to a provisioning scope", async () => {
  const client = {
    async query() {
      return { rowCount: 0, rows: [{ changed: true }] };
    },
  } as unknown as PoolClient;
  await scopedStorage(client, randomUUID(), async (tx) => {
    assertStorageContract(tx);
    assert.equal(tx.capabilities.membershipAdmin, undefined);
  });
  await scopedStorage(
    client,
    randomUUID(),
    async (tx) => {
      assertStorageContract(tx);
      assert.equal(tx.capabilities.membershipAdmin, undefined);
    },
    async () => true,
  );
  let escaped: (() => Promise<boolean>) | undefined;
  await provisionedStorage(
    client,
    randomUUID(),
    async (tx) => {
      assertStorageContract(tx);
      const admin = tx.capabilities.membershipAdmin;
      assert.ok(admin, "declared for a provisioning scope");
      assert.equal(await admin.add(randomUUID()), true);
      escaped = () => admin.add(randomUUID());
    },
    async () => true,
  );
  await assert.rejects(escaped?.() ?? Promise.resolve(), /transaction expired/);
});

/**
 * @intent The Postgres capability maps the three refusal SQLSTATEs to forbidden and lets every other database error through unchanged, so a genuine privilege or row-level-security failure is never mistaken for an ordinary refusal.
 * @guards A broken grant (42501 permission denied) must stay loud: a mapping broad enough to swallow it would hide a provisioner that lost its privileges.
 */
void test("only the three refusal SQLSTATEs become forbidden", async () => {
  const failing = (code: string) =>
    membershipAdmin({
      async query() {
        throw Object.assign(new Error("database"), { code });
      },
    } as unknown as PoolClient);

  for (const code of ["FS001", "FS002", "FS003"]) {
    await assertForbidden(failing(code).add(randomUUID()), code);
    await assertForbidden(failing(code).remove(randomUUID()), code);
  }

  const customFailing = (code: string) =>
    membershipAdmin(
      {
        async query() {
          throw Object.assign(new Error("database"), { code });
        },
      } as unknown as PoolClient,
      { refusalSqlStates: ["AC001", "AC002", "AC003"] },
    );
  await assertForbidden(customFailing("AC001").add(randomUUID()), "AC001");
  await assertForbidden(customFailing("AC002").remove(randomUUID()), "AC002");
  await assertForbidden(customFailing("AC003").remove(randomUUID()), "AC003");
  await assert.rejects(
    customFailing("FS001").add(randomUUID()),
    (error: unknown) =>
      error instanceof Error &&
      !(error instanceof AccessError) &&
      (error as { code?: unknown }).code === "FS001",
  );

  for (const code of ["42501", "42883", "23505"]) {
    await assert.rejects(
      failing(code).add(randomUUID()),
      (error: unknown) =>
        error instanceof Error &&
        !(error instanceof InvariantError) &&
        (error as { code?: unknown }).code === code,
      code,
    );
  }

  await assert.rejects(
    failing("FS001").add("not-a-uuid"),
    (error: unknown) =>
      error instanceof Error && !(error instanceof AccessError),
  );
});
