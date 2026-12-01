BEGIN;

CREATE TABLE jarvis.durable_events (
  tenant_id uuid NOT NULL,
  event_id uuid NOT NULL,
  event_type text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 255),
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, event_id)
);
ALTER TABLE jarvis.durable_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE jarvis.durable_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON jarvis.durable_events
  USING (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT ON jarvis.durable_events TO jarvis_runtime;

COMMIT;
