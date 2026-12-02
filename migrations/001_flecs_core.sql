-- Standalone FlecsTs core schema, forced tenant/actor RLS, stream journal, entity history,
-- and least-privilege membership provisioning.
-- Run as the schema owner/migration role; provision flecs_runtime separately.

BEGIN;

CREATE SCHEMA flecs;
REVOKE ALL ON SCHEMA flecs FROM PUBLIC;
GRANT USAGE ON SCHEMA flecs TO flecs_runtime;

-- Handing SECURITY DEFINER ownership to a NOLOGIN role keeps provisioning isolated from the owner.
-- The role is cluster-wide, so creation is idempotent and any excessive privilege aborts.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'flecs_provisioner') THEN
    CREATE ROLE flecs_provisioner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname = 'flecs_provisioner' AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)
  ) THEN
    RAISE EXCEPTION 'flecs_provisioner must be NOLOGIN, not a superuser and not BYPASSRLS';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members AS link
    WHERE link.member = 'flecs_provisioner'::pg_catalog.regrole
      OR (link.roleid = 'flecs_provisioner'::pg_catalog.regrole
        AND link.member IN (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'flecs_runtime'))
  ) THEN
    RAISE EXCEPTION 'flecs_provisioner must not be a member of, or grant membership to, an application role';
  END IF;
END
$$;

CREATE SEQUENCE flecs.entity_creation_ordinal AS bigint NO CYCLE;

-- Tenant policy configuration and ECS entity storage.
CREATE TABLE flecs.memberships (
  tenant_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  permissions text[] NOT NULL DEFAULT '{}',
  PRIMARY KEY (tenant_id, actor_id)
);

CREATE TABLE flecs.features (
  tenant_id uuid NOT NULL,
  name text NOT NULL,
  enabled boolean NOT NULL,
  PRIMARY KEY (tenant_id, name)
);

CREATE TABLE flecs.entities (
  tenant_id uuid NOT NULL,
  id uuid NOT NULL,
  name text CHECK (name <> '' AND octet_length(name) <= 255 AND strpos(name, '::') = 0),
  parent_id uuid,
  creation_ordinal bigint DEFAULT nextval('flecs.entity_creation_ordinal'),
  archived_at timestamptz,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT entities_parent_fk FOREIGN KEY (tenant_id, parent_id)
    REFERENCES flecs.entities (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT entities_parent_not_self CHECK (id <> parent_id)
);

ALTER SEQUENCE flecs.entity_creation_ordinal OWNED BY flecs.entities.creation_ordinal;

CREATE TABLE flecs.tags (
  tenant_id uuid NOT NULL,
  entity_id uuid NOT NULL,
  name text NOT NULL,
  PRIMARY KEY (tenant_id, entity_id, name),
  FOREIGN KEY (tenant_id, entity_id) REFERENCES flecs.entities ON DELETE CASCADE
);

CREATE TABLE flecs.components (
  tenant_id uuid NOT NULL,
  entity_id uuid NOT NULL,
  name text NOT NULL,
  value jsonb NOT NULL,
  PRIMARY KEY (tenant_id, entity_id, name),
  FOREIGN KEY (tenant_id, entity_id) REFERENCES flecs.entities ON DELETE CASCADE
);

CREATE TABLE flecs.edges (
  tenant_id uuid NOT NULL,
  source uuid NOT NULL,
  relationship text NOT NULL,
  target uuid NOT NULL,
  PRIMARY KEY (tenant_id, source, relationship, target),
  FOREIGN KEY (tenant_id, source) REFERENCES flecs.entities ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, target) REFERENCES flecs.entities ON DELETE CASCADE,
  CONSTRAINT edges_builtin_child_of CHECK (relationship <> 'ChildOf')
);

CREATE TABLE flecs.pair_values (
  tenant_id uuid NOT NULL,
  source uuid NOT NULL,
  component text NOT NULL,
  target uuid NOT NULL,
  value jsonb NOT NULL,
  PRIMARY KEY (tenant_id, source, component, target),
  FOREIGN KEY (tenant_id, source) REFERENCES flecs.entities ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, target) REFERENCES flecs.entities ON DELETE CASCADE
);

CREATE TABLE flecs.entity_history (
  tenant_id uuid NOT NULL,
  id bigint GENERATED ALWAYS AS IDENTITY,
  entity_id uuid NOT NULL,
  tx_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  command text,
  sequence integer NOT NULL,
  ops jsonb NOT NULL,
  snapshot jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, entity_id, sequence)
);

CREATE TABLE flecs.resource_grants (
  tenant_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  resource_id uuid NOT NULL,
  permission text NOT NULL,
  PRIMARY KEY (tenant_id, actor_id, resource_id, permission),
  FOREIGN KEY (tenant_id, actor_id) REFERENCES flecs.memberships ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, resource_id) REFERENCES flecs.entities ON DELETE CASCADE
);

-- A receipt and its result commit in the same transaction; destructed entity references clear cleanly.
CREATE TABLE flecs.receipts (
  tenant_id uuid NOT NULL,
  actor_id uuid NOT NULL,
  command text NOT NULL,
  key text NOT NULL,
  input_hash text NOT NULL,
  result_id uuid,
  result_payload jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, actor_id, command, key),
  CONSTRAINT receipts_tenant_id_result_id_fkey
    FOREIGN KEY (tenant_id, result_id) REFERENCES flecs.entities (tenant_id, id)
    ON DELETE SET NULL (result_id)
);

CREATE TABLE flecs.stream_heads (
  tenant_id uuid PRIMARY KEY,
  position bigint NOT NULL DEFAULT 0,
  visibility bigint NOT NULL DEFAULT 0,
  replay_floor bigint NOT NULL DEFAULT 0,
  CHECK (position >= replay_floor AND replay_floor >= 0)
);

CREATE TABLE flecs.stream_events (
  tenant_id uuid NOT NULL,
  position bigint NOT NULL,
  view_key text NOT NULL,
  previous jsonb,
  value jsonb NOT NULL,
  PRIMARY KEY (tenant_id, view_key, position)
);

CREATE TABLE flecs.stream_views (
  tenant_id uuid NOT NULL,
  view_key text NOT NULL,
  value jsonb NOT NULL,
  position bigint NOT NULL DEFAULT 0,
  replay_floor bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, view_key),
  CONSTRAINT stream_views_position_check CHECK (position >= replay_floor AND replay_floor >= 0)
);

CREATE TABLE flecs.stream_cursors (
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

CREATE TABLE flecs.durable_events (
  tenant_id uuid NOT NULL,
  event_id uuid NOT NULL,
  event_type text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 255),
  payload jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, event_id)
);

-- Indexes for tenant-scoped ECS lookups, keyset pagination, audit history, and stream retention.
CREATE UNIQUE INDEX entities_scoped_name
  ON flecs.entities (tenant_id, parent_id, name) NULLS NOT DISTINCT
  WHERE name IS NOT NULL;

CREATE INDEX entities_child_order
  ON flecs.entities (tenant_id, parent_id, id);

CREATE UNIQUE INDEX entities_tenant_creation_ordinal
  ON flecs.entities (tenant_id, creation_ordinal)
  WHERE creation_ordinal IS NOT NULL;

CREATE INDEX entities_tenant_archived
  ON flecs.entities (tenant_id, archived_at)
  WHERE archived_at IS NOT NULL;

CREATE INDEX entities_tenant_active_order
  ON flecs.entities (tenant_id, creation_ordinal ASC NULLS FIRST, id)
  WHERE archived_at IS NULL;

CREATE INDEX tags_tenant_name_entity
  ON flecs.tags (tenant_id, name, entity_id);

CREATE INDEX components_tenant_name_entity
  ON flecs.components (tenant_id, name, entity_id);

CREATE INDEX edges_tenant_rel_target_source
  ON flecs.edges (tenant_id, relationship, target, source);

CREATE INDEX edges_tenant_target
  ON flecs.edges (tenant_id, target);

CREATE INDEX pair_values_tenant_comp_target_source
  ON flecs.pair_values (tenant_id, component, target, source);

CREATE INDEX entity_history_tx
  ON flecs.entity_history (tenant_id, tx_id);

CREATE INDEX resource_grants_lookup
  ON flecs.resource_grants (tenant_id, actor_id, permission, resource_id);

CREATE INDEX stream_cursors_retention
  ON flecs.stream_cursors (tenant_id, actor_id, issued_at);

-- Forced tenant isolation across every table.
ALTER TABLE flecs.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.memberships
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.features ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.features FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.features
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.entities FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.entities
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.tags ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.tags FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.tags
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.components ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.components FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.components
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.edges FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.edges
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.pair_values ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.pair_values FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.pair_values
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.entity_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.entity_history FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.entity_history
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.resource_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.resource_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.resource_grants
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.receipts
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.stream_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.stream_heads FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.stream_heads
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.stream_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.stream_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.stream_events
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.stream_views ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.stream_views FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.stream_views
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.stream_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.stream_cursors FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.stream_cursors
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

ALTER TABLE flecs.durable_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE flecs.durable_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON flecs.durable_events
  USING (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid);

-- Actor-private restrictions and provisioner row fences.
CREATE POLICY membership_actor ON flecs.memberships AS RESTRICTIVE
  TO flecs_runtime
  USING (actor_id = nullif(current_setting('flecs.actor_id', true), '')::uuid)
  WITH CHECK (actor_id = nullif(current_setting('flecs.actor_id', true), '')::uuid);

CREATE POLICY membership_provisioner_insert ON flecs.memberships AS RESTRICTIVE
  FOR INSERT TO flecs_provisioner
  WITH CHECK (permissions = ARRAY['security.managed']::text[]);

CREATE POLICY membership_provisioner_delete ON flecs.memberships AS RESTRICTIVE
  FOR DELETE TO flecs_provisioner
  USING (actor_id <> nullif(current_setting('flecs.actor_id', true), '')::uuid);

CREATE POLICY grant_actor ON flecs.resource_grants AS RESTRICTIVE
  TO flecs_runtime
  USING (actor_id = nullif(current_setting('flecs.actor_id', true), '')::uuid);

CREATE POLICY resource_grant_provisioner_delete ON flecs.resource_grants AS RESTRICTIVE
  FOR DELETE TO flecs_provisioner
  USING (actor_id <> nullif(current_setting('flecs.actor_id', true), '')::uuid);

CREATE POLICY receipt_actor ON flecs.receipts AS RESTRICTIVE
  USING (actor_id = nullif(current_setting('flecs.actor_id', true), '')::uuid)
  WITH CHECK (actor_id = nullif(current_setting('flecs.actor_id', true), '')::uuid);

CREATE POLICY stream_cursor_actor ON flecs.stream_cursors AS RESTRICTIVE
  USING (actor_id = nullif(current_setting('flecs.actor_id', true), '')::uuid)
  WITH CHECK (actor_id = nullif(current_setting('flecs.actor_id', true), '')::uuid);

-- Revoke default PUBLIC access and grant least-privilege capabilities to runtime and provisioner.
REVOKE ALL ON ALL TABLES IN SCHEMA flecs FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA flecs FROM PUBLIC;

GRANT USAGE ON SEQUENCE flecs.entity_creation_ordinal TO flecs_runtime;

GRANT SELECT ON flecs.memberships TO flecs_runtime;
GRANT SELECT ON flecs.features TO flecs_runtime;
GRANT SELECT ON flecs.resource_grants TO flecs_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON flecs.entities TO flecs_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON flecs.tags TO flecs_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON flecs.components TO flecs_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON flecs.edges TO flecs_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON flecs.pair_values TO flecs_runtime;
GRANT SELECT, INSERT ON flecs.entity_history TO flecs_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON flecs.receipts TO flecs_runtime;
GRANT SELECT, INSERT, UPDATE ON flecs.stream_heads TO flecs_runtime;
GRANT SELECT, INSERT, DELETE ON flecs.stream_events TO flecs_runtime;
GRANT SELECT, INSERT, UPDATE ON flecs.stream_views TO flecs_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON flecs.stream_cursors TO flecs_runtime;
GRANT SELECT, INSERT ON flecs.durable_events TO flecs_runtime;

GRANT USAGE ON SCHEMA flecs TO flecs_provisioner;
GRANT SELECT, INSERT, DELETE ON flecs.memberships TO flecs_provisioner;
GRANT SELECT, DELETE ON flecs.resource_grants TO flecs_provisioner;
GRANT SELECT ON flecs.entities TO flecs_provisioner;
GRANT SELECT ON flecs.tags TO flecs_provisioner;
GRANT SELECT ON flecs.components TO flecs_provisioner;
GRANT SELECT ON flecs.edges TO flecs_provisioner;
GRANT SELECT ON flecs.pair_values TO flecs_provisioner;
GRANT SELECT, INSERT, UPDATE ON flecs.stream_heads TO flecs_provisioner;

-- Stream visibility trigger across policy configuration tables.
CREATE FUNCTION flecs.bump_stream_visibility() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, flecs, pg_temp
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
    INSERT INTO flecs.stream_heads (tenant_id, visibility)
      VALUES (touched_tenant, 1)
      ON CONFLICT (tenant_id) DO UPDATE SET visibility = stream_heads.visibility + 1;
  END LOOP;
  RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION flecs.bump_stream_visibility() FROM PUBLIC;

CREATE TRIGGER stream_visibility_membership AFTER INSERT OR UPDATE OR DELETE
  ON flecs.memberships FOR EACH ROW EXECUTE FUNCTION flecs.bump_stream_visibility();
CREATE TRIGGER stream_visibility_feature AFTER INSERT OR UPDATE OR DELETE
  ON flecs.features FOR EACH ROW EXECUTE FUNCTION flecs.bump_stream_visibility();
CREATE TRIGGER stream_visibility_grant AFTER INSERT OR UPDATE OR DELETE
  ON flecs.resource_grants FOR EACH ROW EXECUTE FUNCTION flecs.bump_stream_visibility();

-- Superuser predicate and least-privilege membership provisioning procedures.
CREATE FUNCTION flecs.security_superuser_actors() RETURNS SETOF uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, flecs, pg_temp
AS $$
  SELECT holder.actor_id
  FROM (
    SELECT CASE
      WHEN subject.name ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN subject.name::uuid
    END AS actor_id
    FROM flecs.entities AS root
    JOIN flecs.entities AS subjects
      ON subjects.tenant_id = root.tenant_id AND subjects.parent_id = root.id AND subjects.name = 'Subject'
        AND subjects.archived_at IS NULL
    JOIN flecs.entities AS subject
      ON subject.tenant_id = root.tenant_id AND subject.parent_id = subjects.id AND subject.archived_at IS NULL
    JOIN flecs.entities AS roles
      ON roles.tenant_id = root.tenant_id AND roles.parent_id = root.id AND roles.name = 'Role'
        AND roles.archived_at IS NULL
    JOIN flecs.entities AS role
      ON role.tenant_id = root.tenant_id AND role.parent_id = roles.id AND role.name = 'superuser'
        AND role.archived_at IS NULL
    JOIN flecs.tags AS subject_tag
      ON subject_tag.tenant_id = subject.tenant_id AND subject_tag.entity_id = subject.id
        AND subject_tag.name = 'Subject'
    JOIN flecs.tags AS role_tag
      ON role_tag.tenant_id = role.tenant_id AND role_tag.entity_id = role.id AND role_tag.name = 'Role'
    JOIN flecs.tags AS system_tag
      ON system_tag.tenant_id = role.tenant_id AND system_tag.entity_id = role.id AND system_tag.name = 'System'
    JOIN flecs.components AS state
      ON state.tenant_id = subject.tenant_id AND state.entity_id = subject.id AND state.name = 'State'
        AND state.value = '"active"'::jsonb
    JOIN flecs.edges AS receives
      ON receives.tenant_id = subject.tenant_id AND receives.source = subject.id
        AND receives.relationship = 'Receives' AND receives.target = role.id
    LEFT JOIN flecs.pair_values AS assignment
      ON assignment.tenant_id = subject.tenant_id AND assignment.source = subject.id
        AND assignment.component = 'Assignment' AND assignment.target = role.id
    WHERE root.tenant_id = nullif(current_setting('flecs.tenant_id', true), '')::uuid
      AND root.parent_id IS NULL AND root.name = 'Security' AND root.archived_at IS NULL
      AND (
        assignment.source IS NULL
        OR CASE
          WHEN jsonb_typeof(assignment.value) = 'object' THEN
            assignment.value -> 'kind' = '"manual"'::jsonb
            AND assignment.value -> 'enabled' = 'true'::jsonb
            AND NOT (assignment.value ?| ARRAY['expiresAt', 'requestedAt', 'decidedAt'])
            AND coalesce(assignment.value -> 'choice', '"none"'::jsonb) = '"none"'::jsonb
            AND coalesce(assignment.value -> 'approval', '"notRequired"'::jsonb) = '"notRequired"'::jsonb
            AND (assignment.value - ARRAY['kind', 'enabled', 'choice', 'approval']) = '{}'::jsonb
          ELSE false
        END
      )
  ) AS holder
  WHERE holder.actor_id IS NOT NULL
  ORDER BY holder.actor_id
$$;

CREATE FUNCTION flecs.security_membership_add(p_actor uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, flecs, pg_temp
AS $$
DECLARE
  v_tenant uuid := nullif(current_setting('flecs.tenant_id', true), '')::uuid;
  v_caller uuid := nullif(current_setting('flecs.actor_id', true), '')::uuid;
BEGIN
  IF v_tenant IS NULL OR v_caller IS NULL OR p_actor IS NULL OR NOT EXISTS (
    SELECT 1 FROM flecs.security_superuser_actors() AS holder(actor_id) WHERE holder.actor_id = v_caller
  ) THEN
    RAISE EXCEPTION 'security_membership_add: the caller is not an active Superuser' USING ERRCODE = 'FS001';
  END IF;

  -- An existing membership is never changed: add only creates the managed row for a new member.
  INSERT INTO flecs.memberships (tenant_id, actor_id, permissions)
    VALUES (v_tenant, p_actor, ARRAY['security.managed']::text[])
    ON CONFLICT (tenant_id, actor_id) DO NOTHING;

  RETURN FOUND;
END
$$;

CREATE FUNCTION flecs.security_membership_remove(p_actor uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, flecs, pg_temp
AS $$
DECLARE
  v_tenant uuid := nullif(current_setting('flecs.tenant_id', true), '')::uuid;
  v_caller uuid := nullif(current_setting('flecs.actor_id', true), '')::uuid;
  v_removed boolean;
BEGIN
  IF v_tenant IS NULL OR v_caller IS NULL OR p_actor IS NULL OR NOT EXISTS (
    SELECT 1 FROM flecs.security_superuser_actors() AS holder(actor_id) WHERE holder.actor_id = v_caller
  ) THEN
    RAISE EXCEPTION 'security_membership_remove: the caller is not an active Superuser' USING ERRCODE = 'FS001';
  END IF;

  IF p_actor = v_caller THEN
    RAISE EXCEPTION 'security_membership_remove: a caller cannot remove its own membership' USING ERRCODE = 'FS002';
  END IF;

  IF EXISTS (
    SELECT 1 FROM flecs.security_superuser_actors() AS holder(actor_id) WHERE holder.actor_id = p_actor
  ) THEN
    RAISE EXCEPTION 'security_membership_remove: cannot remove an active Superuser' USING ERRCODE = 'FS003';
  END IF;

  DELETE FROM flecs.resource_grants WHERE tenant_id = v_tenant AND actor_id = p_actor;
  DELETE FROM flecs.memberships WHERE tenant_id = v_tenant AND actor_id = p_actor;
  v_removed := FOUND;

  RETURN v_removed;
END
$$;

ALTER FUNCTION flecs.security_membership_add(uuid) OWNER TO flecs_provisioner;
ALTER FUNCTION flecs.security_membership_remove(uuid) OWNER TO flecs_provisioner;

REVOKE ALL ON FUNCTION flecs.security_superuser_actors() FROM PUBLIC;
REVOKE ALL ON FUNCTION flecs.security_membership_add(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION flecs.security_membership_remove(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION flecs.security_superuser_actors() TO flecs_runtime;
GRANT EXECUTE ON FUNCTION flecs.security_superuser_actors() TO flecs_provisioner;
GRANT EXECUTE ON FUNCTION flecs.security_membership_add(uuid) TO flecs_runtime;
GRANT EXECUTE ON FUNCTION flecs.security_membership_remove(uuid) TO flecs_runtime;

COMMIT;
