BEGIN;

CREATE TABLE jarvis.stream_heads (
  tenant_id uuid PRIMARY KEY,
  position bigint NOT NULL DEFAULT 0,
  visibility bigint NOT NULL DEFAULT 0,
  replay_floor bigint NOT NULL DEFAULT 0,
  CHECK (position >= replay_floor AND replay_floor >= 0)
);
CREATE TABLE jarvis.stream_events (
  tenant_id uuid NOT NULL,
  position bigint NOT NULL,
  view_key text NOT NULL,
  previous jsonb,
  value jsonb NOT NULL,
  PRIMARY KEY (tenant_id, position)
);
CREATE INDEX stream_events_view ON jarvis.stream_events (tenant_id, view_key, position);

CREATE TABLE jarvis.stream_views (
  tenant_id uuid NOT NULL,
  view_key text NOT NULL,
  value jsonb NOT NULL,
  PRIMARY KEY (tenant_id, view_key)
);

CREATE TABLE jarvis.stream_cursors (
  tenant_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  view_key text NOT NULL,
  cursor uuid NOT NULL,
  visibility bigint NOT NULL,
  position bigint NOT NULL,
  issued_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, actor_id, view_key, cursor),
  UNIQUE (tenant_id, actor_id, view_key, visibility, position)
);
CREATE INDEX stream_cursors_retention ON jarvis.stream_cursors
  (tenant_id, actor_id, issued_at);

DO $$
DECLARE
  table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY['stream_heads', 'stream_events', 'stream_views', 'stream_cursors'] LOOP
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

CREATE POLICY stream_cursor_actor ON jarvis.stream_cursors AS RESTRICTIVE
  USING (actor_id = nullif(current_setting('jarvis.actor_id', true), '')::uuid)
  WITH CHECK (actor_id = nullif(current_setting('jarvis.actor_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE ON jarvis.stream_heads TO jarvis_runtime;
GRANT SELECT, INSERT, UPDATE ON jarvis.stream_views TO jarvis_runtime;
GRANT SELECT, INSERT, DELETE ON jarvis.stream_events TO jarvis_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON jarvis.stream_cursors TO jarvis_runtime;

-- Track every policy dependency used by the invoice and profile readers.
CREATE FUNCTION jarvis.bump_stream_visibility() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, jarvis
AS $$
DECLARE
  changed_tenants uuid[];
  touched_tenant uuid;
BEGIN
  IF TG_OP = 'INSERT' THEN
    changed_tenants := ARRAY[NEW.tenant_id];
  ELSIF TG_OP = 'DELETE' THEN
    changed_tenants := ARRAY[OLD.tenant_id];
  ELSIF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
    changed_tenants := ARRAY[OLD.tenant_id, NEW.tenant_id];
  ELSE
    changed_tenants := ARRAY[NEW.tenant_id];
  END IF;

  FOR touched_tenant IN SELECT unnest(changed_tenants) ORDER BY 1 LOOP
    INSERT INTO jarvis.stream_heads (tenant_id, visibility)
      VALUES (touched_tenant, 1)
      ON CONFLICT (tenant_id) DO UPDATE SET visibility = stream_heads.visibility + 1;
  END LOOP;
  RETURN NULL;
END
$$;

CREATE TRIGGER stream_visibility_membership AFTER INSERT OR UPDATE OR DELETE
  ON jarvis.memberships FOR EACH ROW EXECUTE FUNCTION jarvis.bump_stream_visibility();
CREATE TRIGGER stream_visibility_feature AFTER INSERT OR UPDATE OR DELETE
  ON jarvis.features FOR EACH ROW EXECUTE FUNCTION jarvis.bump_stream_visibility();
CREATE TRIGGER stream_visibility_grant AFTER INSERT OR UPDATE OR DELETE
  ON jarvis.resource_grants FOR EACH ROW EXECUTE FUNCTION jarvis.bump_stream_visibility();

COMMIT;
