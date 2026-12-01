import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { InvariantError, createEcsEngine } from "../src";
import { Double } from "./ecs-tx-double";

// The architecture lint fixtures use this path as their TypeScript test project sample.
/**
 * @intent A keyed command on non-policy storage rejects before the command callback runs.
 * @guards The engine must never silently execute a retryable command without receipt support.
 */
void test("non-policy storage rejects idempotency keys", async () => {
  const engine = createEcsEngine({ storage: new Double(), modules: [] });
  const workspace = engine.workspace({
    tenantId: randomUUID(),
    actorId: randomUUID(),
  } as VerifiedTenantContext);

  await assert.rejects(
    workspace.command(
      { name: "entity.keyed", idempotencyKey: randomUUID() },
      async () => {
        assert.fail("a keyed command must not execute without policy storage");
      },
    ),
    {
      name: InvariantError.name,
      message: "idempotencyKey requires policy storage",
    },
  );
});
