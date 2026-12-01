BEGIN;

-- Soft-delete archival timestamp on entities.
ALTER TABLE jarvis.entities
  ADD COLUMN archived_at timestamptz;

CREATE INDEX entities_tenant_archived
  ON jarvis.entities (tenant_id, archived_at)
  WHERE archived_at IS NOT NULL;

CREATE INDEX entities_tenant_active
  ON jarvis.entities (tenant_id, creation_ordinal, id)
  WHERE archived_at IS NULL;

-- Append-only entity audit history and periodic checkpoint snapshots.
CREATE TABLE jarvis.entity_history (
  tenant_id uuid NOT NULL,
  id bigint GENERATED ALWAYS AS IDENTITY,
  entity_id uuid NOT NULL,
  tx_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  command text,
  sequence integer NOT NULL,
  ops jsonb NOT NULL,
  snapshot jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, entity_id, sequence)
);

CREATE INDEX entity_history_entity
  ON jarvis.entity_history (tenant_id, entity_id, sequence DESC);

CREATE INDEX entity_history_tx
  ON jarvis.entity_history (tenant_id, tx_id);

ALTER TABLE jarvis.entity_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE jarvis.entity_history FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant ON jarvis.entity_history
  USING (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid);

REVOKE ALL ON jarvis.entity_history FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT ON jarvis.entity_history TO jarvis_runtime;

COMMIT;
