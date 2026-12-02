import { existsSync, readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { InvariantError } from "../ecs/errors";

/** Minimal query-capable SQL client (`pg.Client` / `pg.PoolClient`) for migration execution. */
export type MigrationSqlClient = Readonly<{
  query(text: string): Promise<unknown>;
}>;

/** Optional PostgreSQL schema, role, GUC prefix, and refusal SQLSTATE overrides for rendering migrations. */
export type MigrationSchemaConfig = Readonly<{
  schema?: string;
  runtimeRole?: string;
  provisionerRole?: string;
  gucPrefix?: string;
  refusalSqlStates?: readonly string[];
}>;

const sqlIdentifierPattern = /^[a-z_][a-z0-9_]{0,62}$/;
const sqlStatePattern = /^[A-Z0-9]{5}$/;
const defaultRefusalSqlStates = ["FS001", "FS002", "FS003"] as const;
const migrationRewritePattern = new RegExp(
  [
    "'flecs\\.tenant_id'",
    "'flecs\\.actor_id'",
    "'flecs'",
    "'(FS00[123])'",
    "\\bflecs_runtime\\b",
    "\\bflecs_provisioner\\b",
    "\\bflecs\\.(?!tenant_id\\b|actor_id\\b)([a-z_][a-z0-9_]*)\\b",
    "([Ss][Cc][Hh][Ee][Mm][Aa](?:\\s+[Ii][Ff]\\s+(?:[Nn][Oo][Tt]\\s+)?[Ee][Xx][Ii][Ss][Tt][Ss])?\\s+)flecs\\b(?!\\.)",
    "([Ss][Ee][Aa][Rr][Cc][Hh]_[Pp][Aa][Tt][Hh]\\s*(?:=|[Tt][Oo])\\s*(?:[A-Za-z_][A-Za-z0-9_]*\\s*,\\s*)*)flecs\\b(?!\\.)",
  ].join("|"),
  "g",
);

function validateIdentifier(value: string, label: string): string {
  if (!sqlIdentifierPattern.test(value)) {
    throw new InvariantError(`invalid PostgreSQL ${label} identifier`);
  }

  return value;
}

function validateSqlStates(
  states: readonly string[],
): readonly [string, string, string] {
  for (const state of states) {
    if (!sqlStatePattern.test(state)) {
      throw new InvariantError("invalid PostgreSQL SQLSTATE");
    }
  }

  return [
    states[0] ?? defaultRefusalSqlStates[0],
    states[1] ?? defaultRefusalSqlStates[1],
    states[2] ?? defaultRefusalSqlStates[2],
  ];
}

function resolveMigrationSchema(db?: MigrationSchemaConfig) {
  if (!db) {
    return undefined;
  }

  const schema = validateIdentifier(db.schema ?? "flecs", "schema");
  const runtimeRole = validateIdentifier(
    db.runtimeRole ?? "flecs_runtime",
    "runtimeRole",
  );
  const provisionerRole = validateIdentifier(
    db.provisionerRole ?? "flecs_provisioner",
    "provisionerRole",
  );
  const gucPrefix = validateIdentifier(db.gucPrefix ?? schema, "gucPrefix");
  const sqlStates = validateSqlStates(
    db.refusalSqlStates ?? defaultRefusalSqlStates,
  );
  const isDefault =
    schema === "flecs" &&
    runtimeRole === "flecs_runtime" &&
    provisionerRole === "flecs_provisioner" &&
    gucPrefix === "flecs" &&
    sqlStates[0] === defaultRefusalSqlStates[0] &&
    sqlStates[1] === defaultRefusalSqlStates[1] &&
    sqlStates[2] === defaultRefusalSqlStates[2];

  if (isDefault) {
    return undefined;
  }

  return {
    schema,
    runtimeRole,
    provisionerRole,
    tenantSetting: `${gucPrefix}.tenant_id`,
    actorSetting: `${gucPrefix}.actor_id`,
    sqlStates: {
      FS001: sqlStates[0],
      FS002: sqlStates[1],
      FS003: sqlStates[2],
    } as Record<string, string>,
  };
}

/** Rewrite default `flecs` schema, role, GUC, and SQLSTATE identifiers in migration SQL when `db` overrides defaults. */
export function renderMigrationSql(
  sql: string,
  db?: MigrationSchemaConfig,
): string {
  const target = resolveMigrationSchema(db);

  if (!target) {
    return sql;
  }

  return sql.replace(
    migrationRewritePattern,
    (
      match,
      sqlState: string | undefined,
      objectName: string | undefined,
      schemaPrefix: string | undefined,
      searchPathPrefix: string | undefined,
    ) => {
      if (match === "'flecs.tenant_id'") {
        return `'${target.tenantSetting}'`;
      }

      if (match === "'flecs.actor_id'") {
        return `'${target.actorSetting}'`;
      }

      if (match === "'flecs'") {
        return `'${target.schema}'`;
      }

      if (sqlState !== undefined) {
        return `'${target.sqlStates[sqlState] ?? sqlState}'`;
      }

      if (match === "flecs_runtime") {
        return target.runtimeRole;
      }

      if (match === "flecs_provisioner") {
        return target.provisionerRole;
      }

      if (objectName !== undefined) {
        return `${target.schema}.${objectName}`;
      }

      if (schemaPrefix !== undefined) {
        return `${schemaPrefix}${target.schema}`;
      }

      if (searchPathPrefix !== undefined) {
        return `${searchPathPrefix}${target.schema}`;
      }

      return match;
    },
  );
}

function resolveMigrationsDir(): string {
  const candidates = [
    resolve(__dirname, "../../migrations"),
    resolve(__dirname, "../../../migrations"),
  ];

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }

  return candidates[0] as string;
}

/** Absolute path to the core FlecsTs SQL migrations directory. */
export const migrationsDir = resolveMigrationsDir();

/** List sorted `.sql` migration filenames inside `directory`. */
export function listMigrations(directory: string = migrationsDir): string[] {
  return readdirSync(directory)
    .filter((name) => name.endsWith(".sql"))
    .sort();
}

/** Read a single `.sql` migration file from `directory`. */
export function readMigration(
  name: string,
  directory: string = migrationsDir,
): string {
  return readFileSync(resolve(directory, name), "utf8");
}

function endOfBlockComment(sql: string, index: number): number {
  let depth = 1;

  for (let cursor = index; cursor < sql.length; cursor++) {
    if (sql.startsWith("/*", cursor)) {
      depth++;
      cursor++;
    } else if (sql.startsWith("*/", cursor)) {
      depth--;
      cursor++;

      if (depth === 0) {
        return cursor + 1;
      }
    }
  }

  throw new Error("unterminated block comment in SQL");
}

function endOfQuotedValue(
  sql: string,
  start: number,
  quote: string,
  escapes: boolean,
): number {
  for (let cursor = start + 1; cursor < sql.length; cursor++) {
    if (escapes && sql[cursor] === "\\") {
      cursor++;
    } else if (sql[cursor] === quote) {
      if (sql[cursor + 1] !== quote) {
        return cursor + 1;
      }

      cursor++;
    }
  }

  throw new Error(`unterminated ${quote} in SQL`);
}

function skipToMarker(sql: string, marker: string, from: number): number {
  const found = sql.indexOf(marker, from);

  if (found === -1) {
    throw new Error(`unterminated ${marker} in SQL`);
  }

  return found + marker.length;
}

/**
 * Split a migration using PostgreSQL quote rules and strip top-level comments.
 * Statement-by-statement execution keeps each statement in its own
 * implicit transaction unless the file opens one, which is what production
 * (psql -f) does and what CREATE/DROP INDEX CONCURRENTLY requires.
 */
export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = "";
  let hasCode = false;
  let index = 0;

  const take = (end: number, code: boolean): void => {
    current += sql.slice(index, end);
    hasCode = hasCode || code;
    index = end;
  };

  while (index < sql.length) {
    const char = sql.charAt(index);

    if (sql.startsWith("--", index)) {
      const newline = sql.indexOf("\n", index);
      current += " ";
      index = newline === -1 ? sql.length : newline;
    } else if (sql.startsWith("/*", index)) {
      current += " ";
      index = endOfBlockComment(sql, index + 2);
    } else if (char === "'" || char === '"') {
      const escapes =
        char === "'" && /(?:^|[^\w$])e$/i.test(sql.slice(0, index));
      take(endOfQuotedValue(sql, index, char, escapes), true);
    } else if (char === "$" && !/[\w$]/.test(sql.charAt(index - 1))) {
      const tag = /^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/.exec(
        sql.slice(index),
      )?.[0];
      take(tag ? skipToMarker(sql, tag, index + tag.length) : index + 1, true);
    } else if (char === ";") {
      if (hasCode) {
        statements.push(current.trim());
      }

      current = "";
      hasCode = false;
      index += 1;
    } else {
      take(index + 1, !/\s/.test(char));
    }
  }

  if (hasCode) {
    statements.push(current.trim());
  }

  return statements;
}

/** Apply one migration file statement by statement; returns true when it uses CONCURRENTLY. */
export async function applyMigration(
  client: MigrationSqlClient,
  name: string,
  sql: string,
): Promise<boolean> {
  const statements = splitSqlStatements(sql);

  if (!statements.length) {
    throw new Error(`${name} contains no statements`);
  }

  for (const statement of statements) {
    await client.query(statement);
  }

  return statements.some((statement) =>
    /^(?:CREATE(?:\s+UNIQUE)?\s+INDEX|DROP\s+INDEX|REINDEX\s+INDEX)\s+CONCURRENTLY\b/i.test(
      statement,
    ),
  );
}

/** Apply all core FlecsTs migrations in sorted filename order, followed by any extra directories. */
export async function applyAllMigrations(
  client: MigrationSqlClient,
  extraDirectories: readonly string[] = [],
  db?: MigrationSchemaConfig,
): Promise<void> {
  renderMigrationSql("", db);

  for (const directory of [migrationsDir, ...extraDirectories]) {
    for (const file of listMigrations(directory)) {
      const sql = renderMigrationSql(readMigration(file, directory), db);
      await applyMigration(client, file, sql);
    }
  }
}
