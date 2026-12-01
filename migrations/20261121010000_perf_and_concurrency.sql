BEGIN;

-- Inverted indexes for tenant-scoped ECS lookups.
CREATE INDEX tags_tenant_name_entity
  ON jarvis.tags (tenant_id, name, entity_id);

CREATE INDEX components_tenant_name_entity
  ON jarvis.components (tenant_id, name, entity_id);

CREATE INDEX edges_tenant_rel_target_source
  ON jarvis.edges (tenant_id, relationship, target, source);

CREATE INDEX edges_tenant_target
  ON jarvis.edges (tenant_id, target);

CREATE INDEX pair_values_tenant_comp_target_source
  ON jarvis.pair_values (tenant_id, component, target, source);

CREATE INDEX resource_grants_lookup
  ON jarvis.resource_grants (tenant_id, actor_id, permission, resource_id);

-- Per-view stream positions to avoid tenant-global write contention on stream_heads.
ALTER TABLE jarvis.stream_views
  ADD COLUMN position bigint NOT NULL DEFAULT 0,
  ADD COLUMN replay_floor bigint NOT NULL DEFAULT 0,
  ADD CONSTRAINT stream_views_position_check CHECK (position >= replay_floor AND replay_floor >= 0);

SET LOCAL row_security = off;

UPDATE jarvis.stream_views v
SET
  position = greatest(
    coalesce(
      (SELECT max(e.position) FROM jarvis.stream_events e WHERE e.tenant_id = v.tenant_id AND e.view_key = v.view_key),
      0
    ),
    0
  ),
  replay_floor = greatest(
    coalesce(
      (SELECT max(e.position) FROM jarvis.stream_events e WHERE e.tenant_id = v.tenant_id AND e.view_key = v.view_key),
      0
    ),
    0
  );

DELETE FROM jarvis.stream_events;
DELETE FROM jarvis.stream_cursors;

ALTER TABLE jarvis.stream_events
  DROP CONSTRAINT stream_events_pkey,
  ADD PRIMARY KEY (tenant_id, view_key, position);

DROP INDEX jarvis.stream_events_view;

-- Structured idempotency receipt payload so commands need not allocate revision entities,
-- and clear result_id cleanly if a referenced entity is destructed.
ALTER TABLE jarvis.receipts
  ADD COLUMN result_payload jsonb,
  DROP CONSTRAINT receipts_tenant_id_result_id_fkey,
  ADD CONSTRAINT receipts_tenant_id_result_id_fkey
    FOREIGN KEY (tenant_id, result_id) REFERENCES jarvis.entities (tenant_id, id)
    ON DELETE SET NULL (result_id);

COMMIT;
