-- Run as the schema owner, not the application role. Provision jarvis_runtime separately.
CREATE SCHEMA jarvis;
REVOKE ALL ON SCHEMA jarvis FROM PUBLIC;
GRANT USAGE ON SCHEMA jarvis TO jarvis_runtime;

-- Tenant policy configuration and entity data.
CREATE TABLE jarvis.memberships (
  tenant_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  permissions text[] NOT NULL DEFAULT '{}',
  PRIMARY KEY (tenant_id, actor_id)
);
CREATE TABLE jarvis.features (
  tenant_id uuid NOT NULL,
  name text NOT NULL,
  enabled boolean NOT NULL,
  PRIMARY KEY (tenant_id, name)
);
CREATE TABLE jarvis.entities (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE jarvis.tags (
  tenant_id uuid NOT NULL,
  entity_id uuid NOT NULL,
  name text NOT NULL,
  PRIMARY KEY (tenant_id, entity_id, name),
  FOREIGN KEY (tenant_id, entity_id) REFERENCES jarvis.entities ON DELETE CASCADE
);
CREATE TABLE jarvis.components (
  tenant_id uuid NOT NULL,
  entity_id uuid NOT NULL,
  name text NOT NULL,
  value jsonb NOT NULL,
  PRIMARY KEY (tenant_id, entity_id, name),
  FOREIGN KEY (tenant_id, entity_id) REFERENCES jarvis.entities ON DELETE CASCADE
);
CREATE TABLE jarvis.edges (
  tenant_id uuid NOT NULL,
  source uuid NOT NULL,
  relationship text NOT NULL,
  target uuid NOT NULL,
  PRIMARY KEY (tenant_id, source, relationship, target),
  FOREIGN KEY (tenant_id, source) REFERENCES jarvis.entities ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, target) REFERENCES jarvis.entities ON DELETE CASCADE
);

-- Grants are provisioned and revoked by a separate administrative role.
CREATE TABLE jarvis.customer_invoice_grants (
  tenant_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  customer_id uuid NOT NULL,
  PRIMARY KEY (tenant_id, actor_id, customer_id),
  FOREIGN KEY (tenant_id, actor_id) REFERENCES jarvis.memberships ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, customer_id) REFERENCES jarvis.entities ON DELETE CASCADE
);

-- A receipt and its result are committed in the same transaction.
CREATE TABLE jarvis.receipts (
  tenant_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  command text NOT NULL,
  key text NOT NULL,
  input_hash text NOT NULL,
  result_id uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, actor_id, command, key),
  FOREIGN KEY (tenant_id, result_id) REFERENCES jarvis.entities
);

-- Apply the same tenant boundary to every application table, including receipts
-- and grants; the actor-specific restrictions are added below.
DO $$
DECLARE
  table_name text;
BEGIN
  -- Force tenant policies even for the owner; runtime is a separate role.
  FOREACH table_name IN ARRAY ARRAY[
    'memberships', 'features', 'entities', 'tags', 'components', 'edges',
    'receipts', 'customer_invoice_grants'
  ] LOOP
    EXECUTE format('ALTER TABLE jarvis.%I ENABLE ROW LEVEL SECURITY', table_name);
    EXECUTE format('ALTER TABLE jarvis.%I FORCE ROW LEVEL SECURITY', table_name);
    EXECUTE format($policy$
      CREATE POLICY tenant ON jarvis.%I
        USING (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid)
    $policy$, table_name);
  END LOOP;
END
$$;

-- Policy configuration is readable but never writable by runtime.
GRANT SELECT ON jarvis.memberships, jarvis.features, jarvis.customer_invoice_grants
  TO jarvis_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE
  ON jarvis.entities, jarvis.tags, jarvis.components, jarvis.edges, jarvis.receipts
  TO jarvis_runtime;

-- A receipt is private to its actor as well as its tenant.
CREATE POLICY receipt_actor ON jarvis.receipts AS RESTRICTIVE
  USING (actor_id = nullif(current_setting('jarvis.actor_id', true), '')::uuid)
  WITH CHECK (actor_id = nullif(current_setting('jarvis.actor_id', true), '')::uuid);

CREATE POLICY grant_actor ON jarvis.customer_invoice_grants AS RESTRICTIVE
  USING (actor_id = nullif(current_setting('jarvis.actor_id', true), '')::uuid);
