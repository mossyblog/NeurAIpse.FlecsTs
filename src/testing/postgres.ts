/**
 * The module test kit over real Postgres: the same `TestWorld` as `createTestEngine`
 * (`@mossyblog/flecs-ts/testing`), so a module's tests move between the two unchanged. Use it for
 * what only the database proves: permissions, feature flags, receipts, locks and the non-owner role.
 */
import { randomUUID } from "node:crypto";
import { Pool } from "pg";
import { createEcsEngine } from "../ecs/engine";
import { InvariantError } from "../ecs/errors";
import type { Guard } from "../ecs/mutation";
import type { EcsSlice } from "../ecs/slice";
import type { PolicyStorage } from "../ecs/storage";
import type { VocabularyCatalog } from "../ecs/vocabulary";
import {
  postgresAdapter,
  type PostgresExtensionFactory,
} from "../postgres/index";
import {
  resolvePostgresSchema,
  rewriteSchemaSql,
  type PostgresSchemaConfig,
} from "../postgres/schema";
import { bindTestWorld } from "./world";
import type { TestHttpOptions, TestWorld } from "./world";

/** What `createPostgresTestEngine` builds. */
export type PostgresTestEngineOptions = Readonly<{
  /** The slices to register, in dependency order. */
  slices: readonly EcsSlice<unknown, unknown>[];
  vocabulary?: VocabularyCatalog;
  guards?: readonly Guard[];
  /** Optional transaction-scoped Postgres extensions passed to `postgresAdapter`. */
  extensions?: Readonly<Record<string, PostgresExtensionFactory>>;
  /** Per-extension allowlist mapping extension name to authorized slice names. */
  extensionAccess?: Readonly<Record<string, readonly string[]>>;
  /** Each actor by name with the permissions its membership holds. */
  actors: Readonly<Record<string, readonly string[]>>;
  /** Feature flags enabled for the tenant. */
  features: readonly string[];
  /** The non-owner runtime role's URL; defaults to `FLECS_RUNTIME_URL`. */
  runtimeUrl?: string;
  /** An owner URL used only to seed and to change state the runtime role cannot; defaults to `FLECS_ADMIN_URL`. */
  adminUrl?: string;
  /** Optional PostgreSQL schema, role, GUC prefix, and refusal SQLSTATE overrides. */
  db?: PostgresSchemaConfig;
  http?: TestHttpOptions;
  /** Wrap the Postgres storage the engine runs over, to observe or intercept what the engine hands it. */
  wrapStorage?: (storage: PolicyStorage) => PolicyStorage;
}>;

/** A test world over Postgres, plus what a test needs to change state and clean up. */
export type PostgresTestEngine = TestWorld &
  Readonly<{
    /** The owner pool, for state changes the runtime role cannot make. */
    admin: Pool;
    /** Turn a feature flag on or off for the tenant. */
    setFeature(feature: string, enabled: boolean): Promise<void>;
    /** Close both pools. */
    end(): Promise<void>;
  }>;

/**
 * Seed a fresh tenant (one membership per actor, the enabled features) and serve the slices over the
 * runtime role. The tenant and actor ids are new on every call, so a test is re-runnable on a used
 * database and never depends on rows the migrations or an earlier run left.
 * @param options - Slices, actors, features and connection URLs.
 * @returns The world, the admin pool and `end`.
 */
export async function createPostgresTestEngine(
  options: PostgresTestEngineOptions,
): Promise<PostgresTestEngine> {
  const runtimeUrl = options.runtimeUrl ?? process.env.FLECS_RUNTIME_URL;
  const adminUrl = options.adminUrl ?? process.env.FLECS_ADMIN_URL;

  if (!runtimeUrl || !adminUrl) {
    throw new InvariantError(
      "createPostgresTestEngine needs runtimeUrl and adminUrl (or FLECS_RUNTIME_URL and FLECS_ADMIN_URL)",
    );
  }

  const resolved = resolvePostgresSchema(options.db);
  const tenant = randomUUID();
  const ids = Object.fromEntries(
    Object.keys(options.actors).map((name) => [name, randomUUID()]),
  );
  const admin = new Pool({ connectionString: adminUrl });
  const runtime = new Pool({ connectionString: runtimeUrl });
  const queryAdmin = (sql: string, values: unknown[]) =>
    admin.query(rewriteSchemaSql(sql, resolved), values);

  const end = async () => {
    await runtime.end();
    await admin.end();
  };

  try {
    for (const [name, permissions] of Object.entries(options.actors)) {
      await queryAdmin("INSERT INTO flecs.memberships VALUES ($1,$2,$3)", [
        tenant,
        ids[name],
        [...permissions],
      ]);
    }

    for (const feature of options.features) {
      await queryAdmin("INSERT INTO flecs.features VALUES ($1,$2,true)", [
        tenant,
        feature,
      ]);
    }

    const storage = postgresAdapter({
      pool: runtime,
      verifyIdentity: async (credential) =>
        Object.hasOwn(ids, credential) ? (ids[credential] ?? null) : null,
      extensions: options.extensions,
      ...(options.db ? { db: options.db } : {}),
    });
    const engine = createEcsEngine({
      storage: options.wrapStorage ? options.wrapStorage(storage) : storage,
      vocabulary: options.vocabulary,
      modules: options.slices,
      guards: options.guards,
      extensionAccess: options.extensionAccess,
    }).seal();
    return Object.freeze({
      ...bindTestWorld(engine, tenant, ids, options.http),
      admin,
      async setFeature(feature: string, enabled: boolean) {
        await queryAdmin(
          "INSERT INTO flecs.features VALUES ($1,$2,$3) ON CONFLICT (tenant_id, name) DO UPDATE SET enabled=EXCLUDED.enabled",
          [tenant, feature, enabled],
        );
      },
      end,
    });
  } catch (error) {
    await end();
    throw error;
  }
}
