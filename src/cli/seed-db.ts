import { Client } from "pg";
import { managedAccessMarker } from "../contracts/context";
import {
  resolvePostgresSchema,
  rewriteSchemaSql,
  type PostgresSchemaConfig,
  type ResolvedPostgresSchema,
} from "../postgres/schema";
import {
  bootstrapCapability,
  disabledFeatureMessage,
  hasExactPermission,
  securityFeatureFlag,
  SeedRefusal,
} from "./seed-parse";
import type { SeedFacts, SeedOptions } from "./seed-parse";

export type Reader = Readonly<{ query: Client["query"] }>;

function rewriteQueryArgs(
  args: readonly unknown[],
  resolved: ResolvedPostgresSchema,
): unknown[] {
  const [first, ...rest] = args;

  if (typeof first === "string") {
    return [rewriteSchemaSql(first, resolved), ...rest];
  }

  if (
    typeof first === "object" &&
    first !== null &&
    "text" in first &&
    typeof (first as { text?: unknown }).text === "string"
  ) {
    const queryConfig = first as { text: string };
    return [
      { ...queryConfig, text: rewriteSchemaSql(queryConfig.text, resolved) },
      ...rest,
    ];
  }

  return [...args];
}

function schemaReader(
  client: Client,
  resolved: ResolvedPostgresSchema,
): Reader {
  if (resolved.isDefault) {
    return client;
  }

  const query = ((...args: unknown[]) =>
    Reflect.apply(
      client.query,
      client,
      rewriteQueryArgs(args, resolved),
    ) as unknown) as Client["query"];
  return { query };
}

/** Run `work` in one transaction with the tenant setting applied; read-only transactions cannot write by mistake. */
export async function inTenant<T>(
  client: Client,
  tenant: string,
  mode: "read" | "write",
  work: (client: Reader) => Promise<T>,
  db?: PostgresSchemaConfig,
): Promise<T> {
  const resolved = resolvePostgresSchema(db);
  await client.query(mode === "read" ? "BEGIN READ ONLY" : "BEGIN");

  try {
    const { rows } = await client.query<{ tenant: string }>(
      rewriteSchemaSql(
        "SELECT set_config('flecs.tenant_id', $1, true) AS tenant",
        resolved,
      ),
      [tenant],
    );

    if (rows[0]?.tenant !== tenant) {
      throw new SeedRefusal("the tenant setting could not be applied");
    }

    const result = await work(schemaReader(client, resolved));
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw error;
  }
}

/** The admin connection must be a role that may write memberships and read the Superuser predicate, and not the runtime role. */
export async function requireAdminRole(
  client: Client,
  db?: PostgresSchemaConfig,
): Promise<void> {
  const resolved = resolvePostgresSchema(db);
  const memberships = `${resolved.schema}.memberships`;
  const features = `${resolved.schema}.features`;
  const superuserFn = `${resolved.schema}.security_superuser_actors()`;
  const { rows } = await client.query<{
    who: string;
    writes: boolean;
    reads: boolean;
  }>(
    `SELECT current_user::text AS who,
            CASE
              WHEN to_regclass($1) IS NOT NULL AND to_regclass($2) IS NOT NULL
              THEN has_table_privilege(current_user, $1, 'INSERT')
                AND has_table_privilege(current_user, $1, 'UPDATE')
                AND has_table_privilege(current_user, $2, 'INSERT')
              ELSE false
            END AS writes,
            CASE
              WHEN to_regprocedure($3) IS NOT NULL
              THEN has_function_privilege(current_user, $3, 'EXECUTE')
              ELSE false
            END AS reads`,
    [memberships, features, superuserFn],
  );
  const role = rows[0];

  if (!role?.reads) {
    throw new SeedRefusal(
      `${superuserFn} is missing or not executable by the admin role: apply migration 001_flecs_core.sql as the migrating role`,
    );
  }

  if (role.who === resolved.runtimeRole || !role.writes) {
    throw new SeedRefusal(
      `FLECS_ADMIN_URL connects as ${role.who}, which may not write memberships and features: it must be the admin role, not the runtime role`,
    );
  }
}

/** Open an admin connection with a bounded connect timeout. */
export async function connectAdmin(adminUrl: string): Promise<Client> {
  const client = new Client({
    connectionString: adminUrl,
    connectionTimeoutMillis: 5_000,
  });

  try {
    await client.connect();
    return client;
  } catch (error) {
    await client.end().catch(() => {});
    throw error;
  }
}

/** Take the tenant's session-level advisory lock; a process that dies releases it with its connection. */
export async function lockTenant(
  client: Client,
  tenant: string,
  db?: PostgresSchemaConfig,
): Promise<void> {
  const resolved = resolvePostgresSchema(db);
  await client.query("SET lock_timeout = '60s'");

  try {
    await client.query("SELECT pg_advisory_lock(hashtextextended($1, 0))", [
      `${resolved.gucPrefix}.security.seed:${tenant}`,
    ]);
  } catch (error) {
    throw new SeedRefusal(
      `another seed of tenant ${tenant} is running and did not finish within 60 seconds${error instanceof Error ? `: ${error.message}` : ""}`,
    );
  }

  await client.query("RESET lock_timeout");
}

export async function readSeedFacts(
  client: Client,
  options: SeedOptions,
): Promise<SeedFacts & Readonly<{ featureEnabled: boolean | undefined }>> {
  return inTenant(
    client,
    options.tenant,
    "read",
    async (tx) => {
      const holders = await tx.query<{ actor: string }>(
        "SELECT holder.actor_id::text AS actor FROM flecs.security_superuser_actors() AS holder(actor_id) ORDER BY 1",
      );
      const member = await tx.query<{ permissions: string[] }>(
        "SELECT permissions FROM flecs.memberships WHERE tenant_id = $1 AND actor_id = $2",
        [options.tenant, options.actor],
      );
      const flag = await tx.query<{ enabled: boolean }>(
        "SELECT enabled FROM flecs.features WHERE tenant_id = $1 AND name = $2",
        [options.tenant, securityFeatureFlag],
      );
      return {
        superusers: holders.rows.map((row) => row.actor.toLowerCase()),
        membership: member.rows[0]?.permissions,
        featureEnabled: flag.rows[0]?.enabled,
      };
    },
    options.db,
  );
}

/** How many of the four security containers are live and carry the `Container` tag. */
export async function countProtectedContainers(
  client: Client,
  tenant: string,
  db?: PostgresSchemaConfig,
): Promise<number> {
  return inTenant(
    client,
    tenant,
    "read",
    async (tx) => {
      const { rows } = await tx.query<{ ready: string }>(
        `WITH root AS (
         SELECT id FROM flecs.entities
         WHERE tenant_id = $1 AND parent_id IS NULL AND name = 'Security'
       ), segments AS (
         SELECT id, archived_at FROM flecs.entities WHERE tenant_id = $1 AND id IN (SELECT id FROM root)
         UNION ALL
         SELECT child.id, child.archived_at
         FROM flecs.entities AS child JOIN root ON child.parent_id = root.id
         WHERE child.tenant_id = $1 AND child.name IN ('Subject', 'Role', 'Permission')
       )
       SELECT count(*) AS ready FROM segments
       WHERE archived_at IS NULL AND EXISTS (
         SELECT 1 FROM flecs.tags AS tag
         WHERE tag.tenant_id = $1 AND tag.entity_id = segments.id AND tag.name = 'Container'
       )`,
        [tenant],
      );
      return Number(rows[0]?.ready ?? 0);
    },
    db,
  );
}

/** `security.enabled` is the operator's: an absent row is created enabled, an explicit `false` is reported and never flipped. */
export async function ensureFeature(
  client: Client,
  options: SeedOptions,
  changes: string[],
): Promise<void> {
  const enabled = await inTenant(
    client,
    options.tenant,
    "write",
    async (tx) => {
      const inserted = await tx.query(
        "INSERT INTO flecs.features (tenant_id, name, enabled) VALUES ($1, $2, true) ON CONFLICT (tenant_id, name) DO NOTHING",
        [options.tenant, securityFeatureFlag],
      );
      const { rows } = await tx.query<{ enabled: boolean }>(
        "SELECT enabled FROM flecs.features WHERE tenant_id = $1 AND name = $2",
        [options.tenant, securityFeatureFlag],
      );

      if (inserted.rowCount) {
        changes.push(`enabled feature ${securityFeatureFlag}`);
      }

      return rows[0]?.enabled === true;
    },
    options.db,
  );

  if (!enabled) {
    throw new SeedRefusal(disabledFeatureMessage);
  }
}

/** Commit 1: the one-use capability. The statement itself only creates the row or fills an empty one. */
export async function grantCapability(
  client: Client,
  options: SeedOptions,
  changes: string[],
): Promise<void> {
  const state = await inTenant(
    client,
    options.tenant,
    "write",
    async (tx) => {
      const written = await tx.query(
        `INSERT INTO flecs.memberships (tenant_id, actor_id, permissions)
       VALUES ($1, $2, ARRAY[$3]::text[])
       ON CONFLICT (tenant_id, actor_id) DO UPDATE SET permissions = EXCLUDED.permissions
         WHERE flecs.memberships.permissions = '{}'::text[]`,
        [options.tenant, options.actor, bootstrapCapability],
      );
      const { rows } = await tx.query<{ permissions: string[] }>(
        "SELECT permissions FROM flecs.memberships WHERE tenant_id = $1 AND actor_id = $2",
        [options.tenant, options.actor],
      );
      return { permissions: rows[0]?.permissions, written: written.rowCount };
    },
    options.db,
  );

  if (!hasExactPermission(state.permissions, bootstrapCapability)) {
    throw new SeedRefusal(
      `the membership of ${options.actor} changed while the seed ran and holds ${state.permissions?.join(", ") ?? "nothing"}; nothing was overwritten`,
    );
  }

  if (state.written) {
    changes.push(
      `granted membership {${bootstrapCapability}} to ${options.actor}`,
    );
  }
}

/** Undo commit 1 after the command failed, never from an actor that is a Superuser by then. */
export async function revokeCapability(
  client: Client,
  options: SeedOptions,
  before: SeedFacts["membership"],
): Promise<"revoked" | "unchanged" | "kept"> {
  if (hasExactPermission(before, bootstrapCapability)) {
    return "unchanged";
  }

  const notSuperuser = `AND NOT EXISTS (
           SELECT 1 FROM flecs.security_superuser_actors() AS holder(actor_id) WHERE holder.actor_id = $2
         )`;
  const changed = await inTenant(
    client,
    options.tenant,
    "write",
    (tx) =>
      before === undefined
        ? tx.query(
            `DELETE FROM flecs.memberships WHERE tenant_id = $1 AND actor_id = $2 AND permissions = ARRAY[$3]::text[]
         ${notSuperuser}`,
            [options.tenant, options.actor, bootstrapCapability],
          )
        : tx.query(
            `UPDATE flecs.memberships SET permissions = '{}'::text[]
         WHERE tenant_id = $1 AND actor_id = $2 AND permissions = ARRAY[$3]::text[]
         ${notSuperuser}`,
            [options.tenant, options.actor, bootstrapCapability],
          ),
    options.db,
  );
  return changed.rowCount ? "revoked" : "kept";
}

/** Commit 3: spend the capability, only when the membership is still exactly the capability and the actor is a Superuser. */
export async function spendCapability(
  client: Client,
  options: SeedOptions,
  changes: string[],
): Promise<void> {
  const swapped = await inTenant(
    client,
    options.tenant,
    "write",
    (tx) =>
      tx.query(
        `UPDATE flecs.memberships SET permissions = ARRAY[$3]::text[]
       WHERE tenant_id = $1 AND actor_id = $2 AND permissions = ARRAY[$4]::text[]
         AND EXISTS (
           SELECT 1 FROM flecs.security_superuser_actors() AS holder(actor_id) WHERE holder.actor_id = $2
         )`,
        [
          options.tenant,
          options.actor,
          managedAccessMarker,
          bootstrapCapability,
        ],
      ),
    options.db,
  );

  if (swapped.rowCount !== 1) {
    throw new SeedRefusal(
      `the compare-and-set of ${options.actor} to {${managedAccessMarker}} matched ${swapped.rowCount ?? 0} rows: the membership changed or the actor is not a Superuser. Run the seed again`,
    );
  }

  changes.push(
    `replaced membership {${bootstrapCapability}} with {${managedAccessMarker}}: the capability is spent`,
  );
}
