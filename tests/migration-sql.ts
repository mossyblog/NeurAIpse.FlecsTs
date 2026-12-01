import assert from "node:assert/strict";
import type { PoolClient } from "pg";
import {
  applyMigration as applyCoreMigration,
  listMigrations,
  migrationsDir,
  readMigration,
  splitSqlStatements,
} from "../src/migrations";

export { listMigrations, migrationsDir, readMigration, splitSqlStatements };

/** Apply one migration file statement by statement; true when it uses CONCURRENTLY. */
export async function applyMigration(
  client: PoolClient,
  name: string,
  sql: string,
): Promise<boolean> {
  const statements = splitSqlStatements(sql);
  assert.ok(statements.length > 0, `${name} contains no statements`);
  return applyCoreMigration(client, name, sql);
}
