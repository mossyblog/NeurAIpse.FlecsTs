-- Forward fix for 20261121020000_saas_primitives.sql (append-only, NOT
-- edited): retire two indexes that serve no query.
--
--   * entity_history_entity (tenant_id, entity_id, sequence DESC) duplicates
--     the UNIQUE (tenant_id, entity_id, sequence) constraint index on the same
--     table; btree scans it backwards for DESC, so it only costs write
--     amplification.
--   * entities_tenant_active (tenant_id, creation_ordinal ASC NULLS LAST, id)
--     is superseded by entities_tenant_active_order, whose NULLS FIRST order
--     matches the queries' ORDER BY.
--
-- Non-transactional: DROP INDEX CONCURRENTLY cannot run inside a transaction
-- block. Apply statement by statement. IF EXISTS keeps re-runs safe.
--
-- Guard first: never drop the old index unless its replacement is a valid
-- index (an interrupted CONCURRENTLY build leaves an INVALID one that
-- IF NOT EXISTS would silently skip on re-run).
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_index
    WHERE indexrelid = to_regclass('jarvis.entities_tenant_active_order')
      AND indisvalid
  ) THEN
    RAISE EXCEPTION 'jarvis.entities_tenant_active_order is missing or INVALID; re-run 20261122000000 first';
  END IF;
END
$$;

DROP INDEX CONCURRENTLY IF EXISTS jarvis.entity_history_entity;
DROP INDEX CONCURRENTLY IF EXISTS jarvis.entities_tenant_active;
