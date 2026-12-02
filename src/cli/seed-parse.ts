import { parseArgs } from "node:util";
import { actorIdSchema, tenantIdSchema } from "../contracts/context";
import { labelSchema } from "../contracts/security-model";
import {
  resolvePostgresSchema,
  type PostgresSchemaConfig,
} from "../postgres/schema";

export const bootstrapCapability = "security.bootstrap";
export const securityFeatureFlag = "security.enabled";
const defaultName = "Superuser";
export const disabledFeatureMessage = `feature ${securityFeatureFlag} is disabled for this tenant; the seed never flips it. Enable it deliberately, then run the seed again`;

/** A wrong invocation or environment: nothing was connected to, nothing changed. Exit code 2. */
export class SeedUsageError extends Error {}

/** The seed refused or failed after looking at the database: the message says why and what, if anything, changed. Exit code 1. */
export class SeedRefusal extends Error {}

/** What the operator asked for. */
export type SeedOptions = Readonly<{
  tenant: string;
  actor: string;
  name: string;
  /** Assert that the tenant has no Superuser; with one present the run is refused instead of ending as a no-op. */
  recover: boolean;
  /** Optional PostgreSQL schema, role, and GUC overrides. */
  db?: PostgresSchemaConfig;
}>;

/** The two connection strings the seed needs; both come from the environment, never from arguments. */
export type SeedUrls = Readonly<{ adminUrl: string; runtimeUrl: string }>;

/** What the seed found in the database before it changed anything. */
export type SeedFacts = Readonly<{
  /** Actor ids (lower case) of the tenant's active Superusers, from `flecs.security_superuser_actors()`. */
  superusers: readonly string[];
  /** The permissions of `--actor`'s membership row, or `undefined` when it has none. */
  membership: readonly string[] | undefined;
}>;

/** What to do about it. */
export type SeedPlan =
  | Readonly<{ action: "seed" }>
  | Readonly<{ action: "finish" }>
  | Readonly<{ action: "noop" }>
  | Readonly<{ action: "refuse"; reason: string }>;

/** Everything the seed did, for the operator and for tests. */
export type SeedReport = Readonly<{
  result: "seeded" | "resumed" | "already-seeded";
  /** One line per change made to the database. Empty for a no-op. */
  changes: readonly string[];
  /** Things the operator should look at that the seed does not change. */
  warnings: readonly string[];
}>;

/** Where the command line writes. */
export type SeedOutput = Readonly<{
  log(line: string): void;
  error(line: string): void;
}>;

const usage = `usage: npm run security:seed -- --tenant <uuid> --actor <uuid> [--name <text>] [--recover] [--schema <name>] [--runtime-role <name>] [--guc-prefix <name>]
  environment: FLECS_ADMIN_URL (the admin database role) and FLECS_RUNTIME_URL (the restricted flecs_runtime role)`;

export function parseDbOptions(
  values: Readonly<{
    schema?: string | undefined;
    "runtime-role"?: string | undefined;
    "guc-prefix"?: string | undefined;
  }>,
  usageText: string,
): PostgresSchemaConfig | undefined {
  const schema = values.schema;
  const runtimeRole = values["runtime-role"];
  const gucPrefix = values["guc-prefix"];

  if (
    schema === undefined &&
    runtimeRole === undefined &&
    gucPrefix === undefined
  ) {
    return undefined;
  }

  const db: PostgresSchemaConfig = {
    ...(schema !== undefined ? { schema } : {}),
    ...(runtimeRole !== undefined ? { runtimeRole } : {}),
    ...(gucPrefix !== undefined ? { gucPrefix } : {}),
  };

  try {
    resolvePostgresSchema(db);
  } catch (error) {
    throw new SeedUsageError(
      `${error instanceof Error ? error.message : "invalid database schema configuration"}\n${usageText}`,
    );
  }

  return db;
}

export function hasExactPermission(
  permissions: readonly string[] | undefined,
  expected: string,
): boolean {
  return permissions?.length === 1 && permissions[0] === expected;
}

/** Reject ambiguous operator input before opening a database connection. */
export function rejectRepeatedOptions(
  tokens: readonly { kind: string; name?: string }[],
  usageText: string,
): void {
  const seen = new Set<string>();

  for (const token of tokens) {
    if (token.kind === "option" && token.name !== undefined) {
      if (seen.has(token.name)) {
        throw new SeedUsageError(
          `--${token.name} may only be supplied once\n${usageText}`,
        );
      }

      seen.add(token.name);
    }
  }
}

/**
 * Parse the command line. Strict: an unknown option, including `--force` (which does not exist), is a usage error.
 * @param argv - The arguments after the script name.
 * @returns The validated options.
 * @throws SeedUsageError for anything but a tenant, an actor, an optional name and `--recover`.
 */
export function parseSeedArguments(argv: readonly string[]): SeedOptions {
  let parsed;

  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: false,
      tokens: true,
      options: {
        tenant: { type: "string" },
        actor: { type: "string" },
        name: { type: "string" },
        recover: { type: "boolean" },
        schema: { type: "string" },
        "runtime-role": { type: "string" },
        "guc-prefix": { type: "string" },
        "security-only": { type: "boolean" },
      },
    });
  } catch (error) {
    const flag = argv.find((argument) => argument.startsWith("--force"));
    throw new SeedUsageError(
      flag
        ? "there is no --force: the seed never overwrites a member and never adds a second Superuser"
        : `${error instanceof Error ? error.message : "invalid arguments"}\n${usage}`,
    );
  }

  rejectRepeatedOptions(parsed.tokens, usage);
  const { values } = parsed;

  if (values["security-only"]) {
    throw new SeedUsageError(
      "--security-only is not implemented: a Superuser holds every declared action (D-14, D-54)",
    );
  }

  const tenant = tenantIdSchema.safeParse(values.tenant);
  const actor = actorIdSchema.safeParse(values.actor);
  const name = labelSchema.safeParse(values.name ?? defaultName);

  if (!tenant.success || !actor.success || !name.success) {
    throw new SeedUsageError(
      `--tenant and --actor must be UUIDs and --name 1 to 200 characters\n${usage}`,
    );
  }

  const db = parseDbOptions(values, usage);
  return {
    tenant: tenant.data.toLowerCase(),
    actor: actor.data.toLowerCase(),
    name: name.data,
    recover: values.recover === true,
    ...(db ? { db } : {}),
  };
}

/** Validate a Postgres URL without including its credentials in errors. */
export function parseDatabaseUrl(value: string, message: string): URL {
  try {
    const url = new URL(value);

    if (url.protocol === "postgres:" || url.protocol === "postgresql:") {
      decodeURIComponent(url.username);
      decodeURIComponent(url.password);
      decodeURIComponent(url.pathname);
      return url;
    }
  } catch {
    throw new SeedUsageError(message);
  }

  throw new SeedUsageError(message);
}

/** The parts of a connection string that name one database as one role; the query string and the password do not. */
export function endpointOf(url: URL): string {
  return [
    decodeURIComponent(url.username),
    url.hostname.toLowerCase(),
    url.port || "5432",
    decodeURIComponent(url.pathname),
  ].join("|");
}

/**
 * Read both database URLs from the environment, before anything is connected to.
 * @param env - The process environment.
 * @returns Both URLs.
 * @throws SeedUsageError when either is missing or not a URL, or when they name the same role and database.
 */
export function readSeedUrls(env: NodeJS.ProcessEnv): SeedUrls {
  const adminUrl = env.FLECS_ADMIN_URL;
  const runtimeUrl = env.FLECS_RUNTIME_URL;

  if (!adminUrl) {
    throw new SeedUsageError(
      "FLECS_ADMIN_URL is required: the seed runs with the admin database credential and never with the runtime one",
    );
  }

  if (!runtimeUrl) {
    throw new SeedUsageError("FLECS_RUNTIME_URL is required");
  }

  const invalid = "FLECS_ADMIN_URL and FLECS_RUNTIME_URL must be database URLs";
  const admin = parseDatabaseUrl(adminUrl, invalid);
  const runtime = parseDatabaseUrl(runtimeUrl, invalid);

  if (endpointOf(admin) === endpointOf(runtime)) {
    throw new SeedUsageError(
      "FLECS_ADMIN_URL names the same role and database as FLECS_RUNTIME_URL: the admin credential is required",
    );
  }

  return { adminUrl, runtimeUrl };
}

/**
 * The decision table of spec 5.4 step 3: what the facts of one tenant and one actor allow.
 * @param facts - What the database holds.
 * @param options - The operator's request.
 * @returns The action to take.
 */
export function decideSeed(facts: SeedFacts, options: SeedOptions): SeedPlan {
  const { superusers, membership } = facts;

  if (superusers.length === 0) {
    return !membership?.length ||
      hasExactPermission(membership, bootstrapCapability)
      ? { action: "seed" }
      : {
          action: "refuse",
          reason: `the membership of ${options.actor} already holds other permissions (${membership.join(", ")}); the seed never overwrites an existing member's permissions`,
        };
  }

  if (options.recover) {
    return {
      action: "refuse",
      reason: `--recover is only for a tenant with no Superuser, and this one has ${superusers.length}; there is no flag that works while a Superuser exists`,
    };
  }

  return superusers.length === 1 &&
    superusers[0] === options.actor &&
    hasExactPermission(membership, bootstrapCapability)
    ? { action: "finish" }
    : { action: "noop" };
}

/** The hint an already seeded tenant gets when its containers are not all protected; the seed never repairs them itself. */
export const containerHint = (ready: number) =>
  `${4 - ready} of the 4 security containers are missing, archived or untagged, so a foreign command could still archive them (D-66); this seed changes nothing: run the repair as a Superuser (POST /api/security/maintenance/containers) or \`npm run security:migrate-managed\` (D-67)`;
