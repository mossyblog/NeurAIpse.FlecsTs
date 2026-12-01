import { existsSync, readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

/** Minimal query-capable SQL client (`pg.Client` / `pg.PoolClient`) for migration execution. */
export type MigrationSqlClient = Readonly<{
  query(text: string): Promise<unknown>;
}>;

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
): Promise<void> {
  for (const directory of [migrationsDir, ...extraDirectories]) {
    for (const file of listMigrations(directory)) {
      await applyMigration(client, file, readMigration(file, directory));
    }
  }
}
