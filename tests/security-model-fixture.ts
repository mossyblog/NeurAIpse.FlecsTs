import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { defineSlice } from "../src";
import type { Workspace } from "../src";
import { registerSecurityDefinitions } from "../src/security";
import type { SecurityDefinitions } from "../src/security";

export const feature = "security.enabled";
export const readOptions = {
  permission: "security.preview",
  feature,
} as const;
export const later = "2030-06-01T00:00:00.000Z";

/**
 * A slice that owns the same definitions as security but grants every write: it isolates what the
 * data shapes and the public Session pair API do from what the security guard decides. It is written
 * only against the module API (`defineSlice`, `Session`, `ReadSession`, `SessionEntity`).
 */
export const probeSlice = defineSlice({
  name: "securityShapes",
  definitions: (registry) => registerSecurityDefinitions(registry),
  guards: () => [() => true],
});

/**
 * Spike S0 scenario, run unchanged against the in-memory store and Postgres: the public Session pair
 * API writes, reads, replaces and removes a per-edge value. `alice` needs `security.configure` and
 * `security.preview` and the `security.enabled` feature.
 * @param alice - A workspace for an actor holding both permissions.
 * @param defs - The security definitions of the probe slice.
 */
export async function pairLifecycle(
  alice: Workspace,
  defs: SecurityDefinitions,
): Promise<void> {
  const run = <R extends { id: string }>(
    name: string,
    work: Parameters<typeof alice.command<R>>[1],
  ) =>
    alice.command(
      {
        name,
        feature,
        permission: "security.configure",
        idempotencyKey: randomUUID(),
      },
      work,
    );
  const ids = { subject: "", role: "", permission: "" };
  const expiring = {
    kind: "manual",
    enabled: false,
    expiresAt: later,
  } as const;

  await run("security.probe.seed", async (session) => {
    const subject = session.create();
    const role = session.create();
    const permission = session.create();
    ids.subject = subject.id;
    ids.role = role.id;
    ids.permission = permission.id;
    subject.add(defs.subject).add(defs.receives, role);
    subject.set(defs.assignment, role, expiring);
    role.add(defs.role).add(defs.grants, permission);
    role.set(defs.grant, permission, { effect: "deny", enabled: true });
    subject.add(defs.holds, permission);
    subject.set(defs.grant, permission, {
      effect: "allow",
      enabled: true,
      expiresAt: later,
    });
    permission.add(defs.permission);
    // The tags and the label the guarded test also tries, so a refusal there is the guard's, not the shape's.
    role.add(defs.system).set(defs.label, "Superuser");
    session.create().add(defs.root);
    return { id: subject.id };
  });

  await alice.read(readOptions, async (read) => {
    const subject = await read.load(ids.subject);
    const role = await read.load(ids.role);
    assert.equal(role.get(defs.label), "Superuser");
    assert.ok(role.has(defs.system));
    assert.deepEqual(await subject.pairs(defs.assignment), [
      { target: ids.role, value: expiring },
    ]);
    assert.deepEqual(await subject.fetch(defs.assignment, ids.role), expiring);
    assert.deepEqual(await subject.pairs(defs.grant), [
      {
        target: ids.permission,
        value: { effect: "allow", enabled: true, expiresAt: later },
      },
    ]);
    assert.deepEqual(subject.targets(defs.receives), [ids.role]);
    assert.deepEqual(subject.targets(defs.holds), [ids.permission]);
    assert.deepEqual(
      (await read.queryPairs(defs.assignment)).map(
        ({ source, target, value }) => [source.id, target.id, value],
      ),
      [[ids.subject, ids.role, expiring]],
    );
    assert.deepEqual(await role.pairs(defs.grant), [
      { target: ids.permission, value: { effect: "deny", enabled: true } },
    ]);
  });

  await run("security.probe.update", async (session) => {
    const subject = await session.load(ids.subject);
    await subject.pairs(defs.assignment);
    subject.set(defs.assignment, ids.role, { kind: "manual", enabled: true });
    return { id: subject.id };
  });
  await alice.read(readOptions, async (read) => {
    const subject = await read.load(ids.subject);
    assert.deepEqual(await subject.fetch(defs.assignment, ids.role), {
      kind: "manual",
      enabled: true,
    });
  });

  await run("security.probe.remove", async (session) => {
    const subject = await session.load(ids.subject);
    subject.remove(defs.assignment, ids.role);
    return { id: subject.id };
  });
  await alice.read(readOptions, async (read) => {
    const subject = await read.load(ids.subject);
    assert.deepEqual(await subject.pairs(defs.assignment), []);
    assert.equal(await subject.fetch(defs.assignment, ids.role), undefined);
    assert.deepEqual(subject.targets(defs.receives), [ids.role]);
  });
}
