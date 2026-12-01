BEGIN;

-- Existing UUIDs do not encode their historical allocation order. Leave those
-- ordinals NULL; ambiguous inheritance across legacy targets must fail closed.
CREATE SEQUENCE jarvis.entity_creation_ordinal AS bigint NO CYCLE;
ALTER TABLE jarvis.entities ADD COLUMN creation_ordinal bigint;
ALTER SEQUENCE jarvis.entity_creation_ordinal OWNED BY jarvis.entities.creation_ordinal;
ALTER TABLE jarvis.entities ALTER COLUMN creation_ordinal
  SET DEFAULT nextval('jarvis.entity_creation_ordinal');
CREATE UNIQUE INDEX entities_tenant_creation_ordinal
  ON jarvis.entities (tenant_id, creation_ordinal) WHERE creation_ordinal IS NOT NULL;
GRANT USAGE ON SEQUENCE jarvis.entity_creation_ordinal TO jarvis_runtime;

COMMIT;
