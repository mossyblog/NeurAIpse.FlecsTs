/**
 * The report of `security:migrate-managed`: a JSON file that holds, for every legacy actor, the permission array
 * it had, so `--rollback <report>` can restore it exactly (spec 5.9, U10, D-61). It is written (and flushed) before the
 * first database write and rewritten atomically after each actor's state changes; it is never overwritten by a new run.
 */
import { randomUUID } from "node:crypto";
import { open, rename, unlink } from "node:fs/promises";
import { z } from "zod";
import { actorIdSchema, managedAccessMarker } from "../contracts/context";
import { seedCapability } from "./migrate-plan";
import type { OrderFinding, Plan } from "./migrate-plan";

const actorStatus = z.enum([
  "planned",
  "flipping",
  "flipped",
  "failed",
  "blocked",
]);
export type ActorStatus = z.infer<typeof actorStatus>;

/** A restorable array: nothing that is the marker or the seed capability, which a rollback must never write. */
const previousArray = z
  .array(z.string().min(1))
  .refine(
    (array) =>
      !array.includes(managedAccessMarker) && !array.includes(seedCapability),
  );

const reportSchema = z
  .object({
    kind: z.literal("security-migrate-managed"),
    version: z.literal(1),
    tenant: z.string().uuid(),
    createdAt: z.string().min(1),
    mode: z.enum(["dry-run", "apply"]),
    /** `dry-run` for a plan, `applying` while an apply runs or died, `complete` when every actor is flipped, `incomplete` when it ended with some not. */
    state: z.enum(["dry-run", "applying", "complete", "incomplete"]),
    actingActor: actorIdSchema.optional(),
    roles: z.array(
      z
        .object({
          digest: z.string().min(1),
          name: z.string().min(1),
          permissions: z.array(z.string().min(1)),
          roleId: z.string().uuid().optional(),
        })
        .strict(),
    ),
    actors: z.array(
      z
        .object({
          actor: actorIdSchema,
          previous: previousArray,
          roleDigest: z.string().min(1).optional(),
          status: actorStatus,
          note: z.string().optional(),
        })
        .strict(),
    ),
    /** The container repair (D-67): the paths it found wrong and whether it ran. Absent from reports written before it existed. */
    containers: z
      .object({
        needed: z.array(z.string().min(1)),
        status: z.enum(["planned", "repaired", "failed"]),
        note: z.string().optional(),
      })
      .strict()
      .optional(),
    alreadyManaged: z.array(actorIdSchema),
    blockers: z.array(
      z
        .object({ actor: actorIdSchema.optional(), reason: z.string().min(1) })
        .strict(),
    ),
    findings: z.array(
      z
        .object({
          cohortId: z.string().uuid(),
          reason: z.string().min(1),
          chain: z.array(
            z
              .object({
                key: z.string().min(1),
                then: z.enum(["include", "exclude"]),
              })
              .strict(),
          ),
        })
        .strict(),
    ),
  })
  .strict();

export type MigrationReport = z.infer<typeof reportSchema>;

/** The report of a plan: every legacy actor is `planned` (or `blocked`), every role has no id yet. */
export function reportOf(
  plan: Plan,
  findings: readonly OrderFinding[],
  header: Readonly<{
    tenant: string;
    mode: "dry-run" | "apply";
    actingActor?: string;
    /** The container paths the dry read found wrong; absent when the engine was not opened (no Superuser to act as). */
    containersNeeded?: readonly string[];
    now: Date;
  }>,
): MigrationReport {
  const blocked = new Set(
    plan.blockers.flatMap((blocker) => (blocker.actor ? [blocker.actor] : [])),
  );
  const digests = new Map(plan.roles.map((role) => [role.key, role.digest]));
  return {
    kind: "security-migrate-managed",
    version: 1,
    tenant: header.tenant,
    createdAt: header.now.toISOString(),
    mode: header.mode,
    state: header.mode === "dry-run" ? "dry-run" : "applying",
    ...(header.actingActor ? { actingActor: header.actingActor } : {}),
    roles: plan.roles.map(({ digest, name, permissions }) => ({
      digest,
      name,
      permissions: [...permissions],
    })),
    actors: plan.actors.map((entry) => ({
      actor: entry.actor,
      previous: [...entry.previous],
      ...(entry.roleKey && digests.has(entry.roleKey)
        ? { roleDigest: digests.get(entry.roleKey) }
        : {}),
      status: blocked.has(entry.actor) ? "blocked" : "planned",
    })),
    ...(header.containersNeeded
      ? {
          containers: {
            needed: [...header.containersNeeded],
            status: "planned" as const,
          },
        }
      : {}),
    alreadyManaged: [...plan.alreadyManaged],
    blockers: plan.blockers.map((blocker) => ({ ...blocker })),
    findings: findings.map((finding) => ({
      cohortId: finding.cohortId,
      reason: finding.reason,
      chain: finding.chain.map((rule) => ({ ...rule })),
    })),
  };
}

/** Write a report that does not exist yet, flushed to disk; an existing file is never overwritten (`wx`). */
export async function createReport(
  path: string,
  report: MigrationReport,
): Promise<void> {
  let file;

  try {
    file = await open(path, "wx", 0o600);
  } catch (error) {
    throw new Error(
      (error as NodeJS.ErrnoException).code === "EEXIST"
        ? `the report file ${path} already exists and is never overwritten: it may hold the arrays a rollback needs; choose a new file name`
        : `cannot create the report file ${path}: ${error instanceof Error ? error.message : "failed"}`,
    );
  }

  try {
    await file.writeFile(`${JSON.stringify(report, undefined, 2)}\n`);
    await file.sync();
  } finally {
    await file.close();
  }
}

/** Replace the report this run created, atomically: the new text is written and flushed beside it, then renamed over it. */
export async function updateReport(
  path: string,
  report: MigrationReport,
): Promise<void> {
  const temporary = `${path}.${randomUUID()}.tmp`;
  const file = await open(temporary, "wx", 0o600);

  try {
    try {
      await file.writeFile(`${JSON.stringify(report, undefined, 2)}\n`);
      await file.sync();
    } finally {
      await file.close();
    }

    await rename(temporary, path);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw error;
  }
}

/**
 * Parse report text strictly. An unknown key, a wrong kind or version, a bad id, or a stored array that holds the
 * marker or the seed capability is refused, because a rollback writes these arrays into `memberships`.
 * @param text - The file's content.
 * @returns The report.
 * @throws Error when the text is not a valid report.
 */
export function parseReport(text: string): MigrationReport {
  let value: unknown;

  try {
    value = JSON.parse(text);
  } catch {
    throw new Error("the report is not JSON");
  }

  const parsed = reportSchema.safeParse(value);

  if (!parsed.success) {
    throw new Error(
      `the report is not a valid security-migrate-managed report: ${parsed.error.issues[0]?.path.join(".") || "root"}: ${parsed.error.issues[0]?.message ?? "invalid"}`,
    );
  }

  const { actors, mode, state } = parsed.data;

  if (
    new Set(actors.map(({ actor }) => actor.toLowerCase())).size !==
      actors.length ||
    (mode === "dry-run") !== (state === "dry-run")
  ) {
    throw new Error(
      "the report is not a valid security-migrate-managed report: duplicate actors or inconsistent mode and state",
    );
  }

  return parsed.data;
}
