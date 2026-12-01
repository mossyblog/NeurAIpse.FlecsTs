BEGIN;

-- Retire legacy Flecs ordinal and identity ledger objects superseded by
-- entity_creation_ordinal (creation_ordinal) and per-view stream positions.
DROP TRIGGER IF EXISTS record_entity_identity ON jarvis.entities;
DROP TRIGGER IF EXISTS check_entity_identity_unchanged ON jarvis.entities;

DROP FUNCTION IF EXISTS jarvis.record_entity_identity();
DROP FUNCTION IF EXISTS jarvis.check_entity_identity_unchanged();

DROP TABLE IF EXISTS jarvis.entity_identities;
DROP TABLE IF EXISTS jarvis.definition_ordinals;

ALTER TABLE jarvis.entities
  DROP COLUMN IF EXISTS native_ordinal;

DROP SEQUENCE IF EXISTS jarvis.native_ordinal_seq;
DROP SEQUENCE IF EXISTS jarvis.definition_ordinal_seq;

COMMIT;
