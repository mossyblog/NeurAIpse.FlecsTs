import { randomUUID } from "node:crypto";
import type { Pool } from "pg";

export type RawSubject = Readonly<{
  actor: string;
  /** The `State` component as JSON text; omit for none. */
  state?: string;
  /** The stored `Assignment` pair value as JSON text; omit for none. */
  assignment?: string;
  archived?: boolean;
  untagged?: boolean;
  /** Leave the `Receives` edge out. */
  unlinked?: boolean;
  /** Entity name instead of the actor id. */
  name?: string;
}>;

/**
 * Build `Security::Subject::<actor>` rows and `Security::Role::superuser` directly in storage as the
 * owner, so the SQL predicate is exercised on rows no slice produced.
 * @param tenant - The tenant to build in.
 * @param subjects - One entry per Subject.
 * @param role - Role tags to leave off, and containers to archive.
 * @returns The ids the tests refer to.
 */
export async function seedTree(
  admin: Pool,
  tenant: string,
  subjects: readonly RawSubject[],
  role: Readonly<{
    withoutSystem?: boolean;
    withoutRoleTag?: boolean;
    archiveRole?: boolean;
  }> = {},
) {
  const ids = {
    security: randomUUID(),
    subjects: randomUUID(),
    roles: randomUUID(),
    superuser: randomUUID(),
  };
  const entity = (id: string, name: string, parent: string | null) =>
    admin.query(
      "INSERT INTO jarvis.entities (tenant_id,id,name,parent_id) VALUES ($1,$2,$3,$4)",
      [tenant, id, name, parent],
    );
  const tag = (id: string, name: string) =>
    admin.query("INSERT INTO jarvis.tags VALUES ($1,$2,$3)", [
      tenant,
      id,
      name,
    ]);
  await entity(ids.security, "Security", null);
  await entity(ids.subjects, "Subject", ids.security);
  await entity(ids.roles, "Role", ids.security);
  await entity(ids.superuser, "superuser", ids.roles);

  if (!role.withoutRoleTag) {
    await tag(ids.superuser, "Role");
  }

  if (!role.withoutSystem) {
    await tag(ids.superuser, "System");
  }

  if (role.archiveRole) {
    await admin.query(
      "UPDATE jarvis.entities SET archived_at=now() WHERE tenant_id=$1 AND id=$2",
      [tenant, ids.superuser],
    );
  }

  const subjectIds = new Map<string, string>();

  for (const subject of subjects) {
    const id = randomUUID();
    subjectIds.set(subject.actor, id);
    await entity(id, subject.name ?? subject.actor, ids.subjects);

    if (!subject.untagged) {
      await tag(id, "Subject");
    }

    if (subject.state !== undefined) {
      await admin.query(
        "INSERT INTO jarvis.components VALUES ($1,$2,'State',$3::jsonb)",
        [tenant, id, subject.state],
      );
    }

    if (!subject.unlinked) {
      await admin.query(
        "INSERT INTO jarvis.edges VALUES ($1,$2,'Receives',$3)",
        [tenant, id, ids.superuser],
      );
    }

    if (subject.assignment !== undefined) {
      await admin.query(
        "INSERT INTO jarvis.pair_values VALUES ($1,$2,'Assignment',$3,$4::jsonb)",
        [tenant, id, ids.superuser, subject.assignment],
      );
    }

    if (subject.archived) {
      await admin.query(
        "UPDATE jarvis.entities SET archived_at=now() WHERE tenant_id=$1 AND id=$2",
        [tenant, id],
      );
    }
  }

  return { ...ids, subjectIds };
}
