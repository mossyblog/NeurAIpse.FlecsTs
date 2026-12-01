BEGIN;

-- Old tables recorded separate relative sequences. Leave historical native
-- ranks unknown: neither UUIDs nor the old counters reconstruct interleaving.
CREATE SEQUENCE jarvis.native_ordinal_seq AS bigint START WITH 1024 NO CYCLE;
ALTER TABLE jarvis.entities ADD COLUMN native_ordinal bigint;
ALTER TABLE jarvis.entities ALTER COLUMN native_ordinal
  SET DEFAULT nextval('jarvis.native_ordinal_seq');
ALTER TABLE jarvis.definition_ordinals ADD COLUMN native_ordinal bigint;
ALTER TABLE jarvis.definition_ordinals ADD COLUMN allocation text;
CREATE UNIQUE INDEX entities_tenant_native_ordinal
  ON jarvis.entities (tenant_id, native_ordinal) WHERE native_ordinal IS NOT NULL;
CREATE UNIQUE INDEX definition_ordinals_tenant_native_ordinal
  ON jarvis.definition_ordinals (tenant_id, native_ordinal) WHERE native_ordinal IS NOT NULL;
GRANT USAGE ON SEQUENCE jarvis.native_ordinal_seq TO jarvis_runtime;

COMMIT;
