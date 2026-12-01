import { randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import type { StreamJournal } from "../ecs/stream";
import { watchReplayWindow } from "../contracts/watch";
import { InvariantError, StorageConflict } from "../ecs/errors";
import { actorSettingSql } from "./tenant-query";

async function updateExistingViewRow(
  client: PoolClient,
  tenant: string,
  view: string,
  payload: string,
  prevPayload: string,
): Promise<void> {
  await client.query(
    `WITH updated AS (
           UPDATE jarvis.stream_views
           SET value=$3::jsonb,
               position=jarvis.stream_views.position+1,
               replay_floor=greatest(jarvis.stream_views.replay_floor, jarvis.stream_views.position+1-$4)
           WHERE tenant_id=$1 AND view_key=$2
           RETURNING position, replay_floor
         ),
         inserted AS (
           INSERT INTO jarvis.stream_events (tenant_id,view_key,position,previous,value)
           SELECT $1,$2,u.position,$5::jsonb,$3::jsonb
           FROM updated u
         )
         DELETE FROM jarvis.stream_events e
         USING updated u
         WHERE e.tenant_id=$1 AND e.view_key=$2 AND e.position<=u.replay_floor`,
    [tenant, view, payload, watchReplayWindow, prevPayload],
  );
}

async function upsertNewViewRow(
  client: PoolClient,
  tenant: string,
  view: string,
  payload: string,
): Promise<void> {
  const upserted = await client.query<{
    position: string;
    replay_floor: string;
  }>(
    `INSERT INTO jarvis.stream_views (tenant_id,view_key,value,position,replay_floor)
         VALUES ($1,$2,$3::jsonb,1,0)
         ON CONFLICT (tenant_id,view_key) DO UPDATE SET
           value=excluded.value,
           position=jarvis.stream_views.position+1,
           replay_floor=greatest(jarvis.stream_views.replay_floor, jarvis.stream_views.position+1-$4)
         RETURNING position, replay_floor`,
    [tenant, view, payload, watchReplayWindow],
  );
  const upsertedRow = upserted.rows[0];

  if (!upsertedRow) {
    throw new InvariantError("stream view upsert returned no row");
  }

  const { position, replay_floor } = upsertedRow;
  await client.query(
    `INSERT INTO jarvis.stream_events (tenant_id,view_key,position,previous,value)
         VALUES ($1,$2,$3,
           CASE WHEN $3::bigint > 1
             THEN (SELECT value FROM jarvis.stream_events WHERE tenant_id=$1 AND view_key=$2 AND position=$3::bigint - 1)
             ELSE NULL::jsonb
           END,
           $4::jsonb)`,
    [tenant, view, position, payload],
  );

  if (BigInt(replay_floor) > 0n) {
    await client.query(
      "DELETE FROM jarvis.stream_events WHERE tenant_id=$1 AND view_key=$2 AND position<=$3",
      [tenant, view, replay_floor],
    );
  }
}

/**
 * Replace a stream view's value, advance its position and journal the change with its predecessor.
 */
async function publishViewRow(
  client: PoolClient,
  tenant: string,
  view: string,
  value: unknown,
): Promise<void> {
  const payload = JSON.stringify(value);
  // Lock the per-view row when it already exists so `previous` always
  // reflects the committed predecessor without touching tenant-global heads.
  const existing = await client.query<{ value: unknown }>(
    "SELECT value FROM jarvis.stream_views WHERE tenant_id=$1 AND view_key=$2 FOR NO KEY UPDATE",
    [tenant, view],
  );
  const existingRow = existing.rows[0];

  if (existingRow) {
    await updateExistingViewRow(
      client,
      tenant,
      view,
      payload,
      JSON.stringify(existingRow.value),
    );
    return;
  }

  await upsertNewViewRow(client, tenant, view, payload);
}

async function readHeadRow(client: PoolClient, tenant: string, view?: string) {
  if (view !== undefined) {
    const { rows } = await client.query(
      `SELECT
         coalesce(v.position, 0) AS position,
         coalesce(h.visibility, 0) AS visibility,
         coalesce(v.replay_floor, 0) AS replay_floor
       FROM (SELECT $1::uuid AS tenant_id, $2::text AS view_key) scope
       LEFT JOIN jarvis.stream_heads h ON h.tenant_id=scope.tenant_id
       LEFT JOIN jarvis.stream_views v ON v.tenant_id=scope.tenant_id AND v.view_key=scope.view_key`,
      [tenant, view],
    );
    return rows[0] ?? { position: "0", visibility: "0", replay_floor: "0" };
  }

  const { rows } = await client.query(
    `SELECT
       COALESCE(
         (SELECT MAX(v.position) FROM jarvis.stream_views v WHERE v.tenant_id = $1),
         h.position,
         0
       ) AS position,
       coalesce(h.visibility, 0) AS visibility,
       coalesce(h.replay_floor, 0) AS replay_floor
     FROM (SELECT $1::uuid AS tenant_id) scope
     LEFT JOIN jarvis.stream_heads h ON h.tenant_id=scope.tenant_id`,
    [tenant],
  );
  return rows[0] ?? { position: "0", visibility: "0", replay_floor: "0" };
}

async function readJournalEntries(
  client: PoolClient,
  tenant: string,
  view: string,
  cursor?: string,
) {
  const state = await readHeadRow(client, tenant, view);
  const head = { position: state.position, visibility: state.visibility };

  if (!cursor) {
    return { head, resumable: false, records: [] };
  }

  const previous = await client.query(
    `SELECT position FROM jarvis.stream_cursors WHERE tenant_id=$1 AND actor_id=${actorSettingSql}
       AND view_key=$2 AND cursor=$3 AND visibility=$4 AND position BETWEEN $5 AND $6
       AND issued_at>now()-interval '24 hours'`,
    [tenant, view, cursor, head.visibility, state.replay_floor, head.position],
  );

  if (!previous.rowCount) {
    return { head, resumable: false, records: [] };
  }

  if (String(previous.rows[0].position) === String(head.position)) {
    return { head, resumable: true, records: [] };
  }

  const events = await client.query(
    `SELECT position,previous,value FROM jarvis.stream_events
     WHERE tenant_id=$1 AND view_key=$2 AND position>$3 AND position<=$4 ORDER BY position`,
    [tenant, view, previous.rows[0].position, head.position],
  );
  return { head, resumable: true, records: events.rows };
}

async function issueCursorRow(
  client: PoolClient,
  tenant: string,
  view: string,
  { visibility, position }: Readonly<{ visibility: string; position: string }>,
): Promise<string> {
  const cursor = randomUUID();
  await client.query(
    `DELETE FROM jarvis.stream_cursors WHERE tenant_id=$1 AND actor_id=${actorSettingSql}
       AND issued_at<=now()-interval '24 hours'`,
    [tenant],
  );
  const result = await client.query<{ cursor: string }>(
    `INSERT INTO jarvis.stream_cursors (tenant_id,actor_id,view_key,cursor,visibility,position)
     VALUES ($1,${actorSettingSql},$2,$3,$4,$5)
     ON CONFLICT (tenant_id, actor_id, view_key, visibility, position)
     DO UPDATE SET issued_at = now()
     RETURNING cursor`,
    [tenant, view, cursor, visibility, position],
  );
  const row = result.rows[0];

  if (!row) {
    throw StorageConflict.race("stream cursor upsert returned no row");
  }

  return row.cursor;
}

/** Build a tenant-scoped Postgres stream journal over the transaction client. */
export function streamJournal(
  client: PoolClient,
  tenant: string,
): StreamJournal {
  return {
    async readStreamHead(view?: string) {
      const { position, visibility } = await readHeadRow(client, tenant, view);
      return { position, visibility };
    },
    async bumpStreamVisibility() {
      await client.query(
        `INSERT INTO jarvis.stream_heads (tenant_id, visibility) VALUES ($1,1)
         ON CONFLICT (tenant_id) DO UPDATE SET visibility=stream_heads.visibility+1`,
        [tenant],
      );
    },
    publishView: (view, value) => publishViewRow(client, tenant, view, value),
    readJournal: (view, cursor) =>
      readJournalEntries(client, tenant, view, cursor),
    issueStreamCursor: (view, point) =>
      issueCursorRow(client, tenant, view, point),
  };
}
