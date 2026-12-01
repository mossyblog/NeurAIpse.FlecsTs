BEGIN;

-- Require a privileged migration connection so forced tenant RLS cannot
-- silently omit existing live entities from the historical ledger.
SET LOCAL row_security = off;
LOCK TABLE jarvis.entities IN SHARE ROW EXCLUSIVE MODE;

CREATE TABLE jarvis.entity_identities (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  native_ordinal bigint,
  PRIMARY KEY (tenant_id, id)
);

INSERT INTO jarvis.entity_identities (tenant_id, id, native_ordinal)
  SELECT tenant_id, id, native_ordinal FROM jarvis.entities;

CREATE UNIQUE INDEX entity_identities_low_ordinal
  ON jarvis.entity_identities (tenant_id, native_ordinal)
  WHERE native_ordinal >= 8 AND native_ordinal < 256;

ALTER TABLE jarvis.entity_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE jarvis.entity_identities FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant ON jarvis.entity_identities FOR SELECT TO jarvis_runtime
  USING (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid);
GRANT SELECT ON jarvis.entity_identities TO jarvis_runtime;

-- Only a successful live entity insert may allocate a historical identity.
-- The ledger write shares the entity's transaction, including rollback.
CREATE FUNCTION jarvis.record_entity_identity() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  INSERT INTO jarvis.entity_identities (tenant_id, id, native_ordinal)
    VALUES (NEW.tenant_id, NEW.id, NEW.native_ordinal);
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION jarvis.record_entity_identity() FROM PUBLIC;

CREATE FUNCTION jarvis.check_entity_identity_unchanged() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.id IS DISTINCT FROM OLD.id
    OR NEW.native_ordinal IS DISTINCT FROM OLD.native_ordinal THEN
    RAISE EXCEPTION 'entity identity is immutable' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION jarvis.check_entity_identity_unchanged() FROM PUBLIC;

CREATE TRIGGER record_entity_identity AFTER INSERT ON jarvis.entities
  FOR EACH ROW EXECUTE FUNCTION jarvis.record_entity_identity();
CREATE TRIGGER check_entity_identity_unchanged BEFORE UPDATE OF tenant_id, id, native_ordinal ON jarvis.entities
  FOR EACH ROW EXECUTE FUNCTION jarvis.check_entity_identity_unchanged();

COMMIT;
