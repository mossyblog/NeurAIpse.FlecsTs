import { cleanupTenant } from "./tenant-cleanup";
import { randomUUID } from "node:crypto";
import { after } from "node:test";
import { Pool } from "pg";
import { postgresAdapter } from "../src/postgres";
import { registerCharacterization } from "./ecs-characterization-cases";
import type { CharStore } from "./ecs-characterization-fronts";

const runtimeUrl = process.env.JARVIS_RUNTIME_URL;
const adminUrl = process.env.JARVIS_ADMIN_URL;

if (!runtimeUrl || !adminUrl) {
  throw new Error(
    "JARVIS_RUNTIME_URL and JARVIS_ADMIN_URL are required; integration tests never skip",
  );
}

const admin = new Pool({ connectionString: adminUrl });
const runtime = new Pool({ connectionString: runtimeUrl, max: 12 });

/** Every case gets its own tenant, so the suite is re-runnable on a used database. */
const postgresStore: CharStore = {
  kind: "pg",
  caps: {
    concurrentTransactions: true,
    retryOnConflict: true,
    durableEvents: true,
  },
  async open() {
    const tenantId = randomUUID();
    const actorId = randomUUID();
    await admin.query(
      "INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions) VALUES ($1,$2,ARRAY['dal.write','dal.read'])",
      [tenantId, actorId],
    );
    await admin.query(
      "INSERT INTO jarvis.features (tenant_id, name, enabled) VALUES ($1,'dal.enabled',true)",
      [tenantId],
    );
    return {
      storage: postgresAdapter(runtime, async (credential) =>
        credential === "ok" ? actorId : null,
      ),
      tenantId,
      actorId,
      close: () => cleanupTenant(admin, tenantId),
    };
  },
};

// One generated test per case × front-end (Transaction, Session); each case
// carries its own @intent/@guards header in ecs-characterization-cases.ts.
registerCharacterization(postgresStore);

after(async () => {
  await runtime.end();
  await admin.end();
});
