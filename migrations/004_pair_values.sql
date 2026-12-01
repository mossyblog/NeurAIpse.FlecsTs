CREATE TABLE jarvis.pair_values (
  tenant_id uuid NOT NULL,
  source uuid NOT NULL,
  component text NOT NULL,
  target uuid NOT NULL,
  value jsonb NOT NULL,
  PRIMARY KEY (tenant_id, source, component, target),
  FOREIGN KEY (tenant_id, source) REFERENCES jarvis.entities ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, target) REFERENCES jarvis.entities ON DELETE CASCADE
);
ALTER TABLE jarvis.pair_values ENABLE ROW LEVEL SECURITY;
ALTER TABLE jarvis.pair_values FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON jarvis.pair_values
  USING (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON jarvis.pair_values TO jarvis_runtime;
