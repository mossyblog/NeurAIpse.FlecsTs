BEGIN;

CREATE SEQUENCE jarvis.definition_ordinal_seq AS bigint;
CREATE TABLE jarvis.definition_ordinals (
  tenant_id uuid NOT NULL,
  name text NOT NULL,
  kind text NOT NULL CHECK (kind IN ('tag', 'component', 'relationship')),
  ordinal bigint NOT NULL DEFAULT nextval('jarvis.definition_ordinal_seq'),
  PRIMARY KEY (tenant_id, name),
  UNIQUE (tenant_id, ordinal)
);
ALTER TABLE jarvis.definition_ordinals ENABLE ROW LEVEL SECURITY;
ALTER TABLE jarvis.definition_ordinals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON jarvis.definition_ordinals
  USING (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT ON jarvis.definition_ordinals TO jarvis_runtime;
GRANT USAGE ON SEQUENCE jarvis.definition_ordinal_seq TO jarvis_runtime;

COMMIT;
