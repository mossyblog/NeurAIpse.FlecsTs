-- Membership provisioning for the security module (docs/specs/security-module.md §5.5, D-3, U3).
--
-- jarvis_runtime stays write-denied on memberships, features and resource_grants. The only runtime
-- path that changes a membership is one of two narrow SECURITY DEFINER functions, each refusing
-- unless the CALLER currently holds the Superuser predicate in SQL:
--   jarvis.security_membership_add(p_actor)     inserts (tenant, actor, {security.managed}) if absent
--   jarvis.security_membership_remove(p_actor)  deletes the row, never the caller's own
-- plus one read-only predicate, jarvis.security_superuser_actors(), that lists the active Superusers.
--
-- Run as the cluster superuser (as every migration here is): handing function ownership to the
-- NOLOGIN provisioner needs a role that may SET ROLE to it. The role is cluster-wide, so its creation
-- is idempotent and a pre-existing role with login, superuser or BYPASSRLS aborts the migration.
-- Nothing here alters jarvis_runtime.

BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'jarvis_provisioner') THEN
    CREATE ROLE jarvis_provisioner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT;
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
    WHERE rolname = 'jarvis_provisioner' AND (rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)
  ) THEN
    RAISE EXCEPTION 'jarvis_provisioner must be NOLOGIN, not a superuser and not BYPASSRLS';
  END IF;

  -- No inherited privileges, and no one may SET ROLE into it.
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members AS link
    WHERE link.member = 'jarvis_provisioner'::pg_catalog.regrole
      OR (link.roleid = 'jarvis_provisioner'::pg_catalog.regrole
        AND link.member IN (SELECT oid FROM pg_catalog.pg_roles WHERE rolname IN ('jarvis_runtime', 'anon', 'authenticated')))
  ) THEN
    RAISE EXCEPTION 'jarvis_provisioner must not be a member of, or grant membership to, an application role';
  END IF;
END
$$;

-- The actor-private restriction was written without a role list, so it also bound every other role
-- that touches memberships. It exists to keep runtime members from reading each other; scope it to
-- runtime, in place, so there is no moment without it. The provisioner (and the owner, for the
-- seed) then see the tenant's rows through the tenant policy alone.
ALTER POLICY membership_actor ON jarvis.memberships TO jarvis_runtime;

-- Row-level fences on top of the table grants: the provisioner can only ever insert a managed
-- membership and can never delete the caller's own row, whatever a function body does.
CREATE POLICY membership_provisioner_insert ON jarvis.memberships AS RESTRICTIVE
  FOR INSERT TO jarvis_provisioner
  WITH CHECK (permissions = ARRAY['security.managed']::text[]);
CREATE POLICY membership_provisioner_delete ON jarvis.memberships AS RESTRICTIVE
  FOR DELETE TO jarvis_provisioner
  USING (actor_id <> nullif(current_setting('jarvis.actor_id', true), '')::uuid);

-- The provisioner reads the Superuser facts, changes memberships, and bumps the stream visibility
-- (the membership trigger runs as the function owner). Nothing else.
GRANT USAGE ON SCHEMA jarvis TO jarvis_provisioner;
GRANT SELECT, INSERT, DELETE ON jarvis.memberships TO jarvis_provisioner;
GRANT SELECT ON jarvis.entities TO jarvis_provisioner;
GRANT SELECT ON jarvis.tags TO jarvis_provisioner;
GRANT SELECT ON jarvis.components TO jarvis_provisioner;
GRANT SELECT ON jarvis.edges TO jarvis_provisioner;
GRANT SELECT ON jarvis.pair_values TO jarvis_provisioner;
GRANT SELECT, INSERT, UPDATE ON jarvis.stream_heads TO jarvis_provisioner;

-- The membership trigger fires as the function owner from here on, so its body must not resolve an
-- unqualified type through the temp schema either (the pinned migration leaves search_path without
-- pg_temp, which Postgres then searches first). Only the setting changes; the body is untouched.
ALTER FUNCTION jarvis.bump_stream_visibility() SET search_path = pg_catalog, jarvis, pg_temp;

-- The Superuser predicate: the active, non-archived Subjects at Security::Subject::<actor> whose
-- State is "active" and that Receive the System role at Security::Role::superuser through an enabled,
-- manual, non-expiring assignment (no pair value counts as the default). The tenant comes from the
-- session setting only. Every relation is schema-qualified, and pg_temp is listed last in the path of
-- every function here: unlisted, Postgres searches the temp schema FIRST for relation and type names,
-- so a runtime-created temp domain named uuid would run as the provisioner.
CREATE FUNCTION jarvis.security_superuser_actors() RETURNS SETOF uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, jarvis, pg_temp
AS $$
  SELECT holder.actor_id
  FROM (
    SELECT CASE
      WHEN subject.name ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN subject.name::uuid
    END AS actor_id
    FROM jarvis.entities AS root
    JOIN jarvis.entities AS subjects
      ON subjects.tenant_id = root.tenant_id AND subjects.parent_id = root.id AND subjects.name = 'Subject'
        AND subjects.archived_at IS NULL
    JOIN jarvis.entities AS subject
      ON subject.tenant_id = root.tenant_id AND subject.parent_id = subjects.id AND subject.archived_at IS NULL
    JOIN jarvis.entities AS roles
      ON roles.tenant_id = root.tenant_id AND roles.parent_id = root.id AND roles.name = 'Role'
        AND roles.archived_at IS NULL
    JOIN jarvis.entities AS role
      ON role.tenant_id = root.tenant_id AND role.parent_id = roles.id AND role.name = 'superuser'
        AND role.archived_at IS NULL
    JOIN jarvis.tags AS subject_tag
      ON subject_tag.tenant_id = subject.tenant_id AND subject_tag.entity_id = subject.id
        AND subject_tag.name = 'Subject'
    JOIN jarvis.tags AS role_tag
      ON role_tag.tenant_id = role.tenant_id AND role_tag.entity_id = role.id AND role_tag.name = 'Role'
    JOIN jarvis.tags AS system_tag
      ON system_tag.tenant_id = role.tenant_id AND system_tag.entity_id = role.id AND system_tag.name = 'System'
    JOIN jarvis.components AS state
      ON state.tenant_id = subject.tenant_id AND state.entity_id = subject.id AND state.name = 'State'
        AND state.value = '"active"'::jsonb
    JOIN jarvis.edges AS receives
      ON receives.tenant_id = subject.tenant_id AND receives.source = subject.id
        AND receives.relationship = 'Receives' AND receives.target = role.id
    LEFT JOIN jarvis.pair_values AS assignment
      ON assignment.tenant_id = subject.tenant_id AND assignment.source = subject.id
        AND assignment.component = 'Assignment' AND assignment.target = role.id
    WHERE root.tenant_id = nullif(current_setting('jarvis.tenant_id', true), '')::uuid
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

CREATE FUNCTION jarvis.security_membership_add(p_actor uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, jarvis, pg_temp
AS $$
DECLARE
  v_tenant uuid := nullif(current_setting('jarvis.tenant_id', true), '')::uuid;
  v_caller uuid := nullif(current_setting('jarvis.actor_id', true), '')::uuid;
BEGIN
  IF v_tenant IS NULL OR v_caller IS NULL OR p_actor IS NULL OR NOT EXISTS (
    SELECT 1 FROM jarvis.security_superuser_actors() AS holder(actor_id) WHERE holder.actor_id = v_caller
  ) THEN
    RAISE EXCEPTION 'security_membership_add: the caller is not an active Superuser' USING ERRCODE = 'JS001';
  END IF;

  -- An existing membership is never changed: add only creates the managed row for a new member.
  INSERT INTO jarvis.memberships (tenant_id, actor_id, permissions)
    VALUES (v_tenant, p_actor, ARRAY['security.managed']::text[])
    ON CONFLICT (tenant_id, actor_id) DO NOTHING;

  RETURN FOUND;
END
$$;

CREATE FUNCTION jarvis.security_membership_remove(p_actor uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, jarvis, pg_temp
AS $$
DECLARE
  v_tenant uuid := nullif(current_setting('jarvis.tenant_id', true), '')::uuid;
  v_caller uuid := nullif(current_setting('jarvis.actor_id', true), '')::uuid;
BEGIN
  IF v_tenant IS NULL OR v_caller IS NULL OR p_actor IS NULL OR NOT EXISTS (
    SELECT 1 FROM jarvis.security_superuser_actors() AS holder(actor_id) WHERE holder.actor_id = v_caller
  ) THEN
    RAISE EXCEPTION 'security_membership_remove: the caller is not an active Superuser' USING ERRCODE = 'JS001';
  END IF;

  IF p_actor = v_caller THEN
    RAISE EXCEPTION 'security_membership_remove: a caller cannot remove its own membership' USING ERRCODE = 'JS002';
  END IF;

  DELETE FROM jarvis.memberships WHERE tenant_id = v_tenant AND actor_id = p_actor;

  RETURN FOUND;
END
$$;

ALTER FUNCTION jarvis.security_membership_add(uuid) OWNER TO jarvis_provisioner;
ALTER FUNCTION jarvis.security_membership_remove(uuid) OWNER TO jarvis_provisioner;

REVOKE ALL ON FUNCTION jarvis.security_superuser_actors() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION jarvis.security_membership_add(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION jarvis.security_membership_remove(uuid) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION jarvis.security_superuser_actors() TO jarvis_runtime;
GRANT EXECUTE ON FUNCTION jarvis.security_superuser_actors() TO jarvis_provisioner;
GRANT EXECUTE ON FUNCTION jarvis.security_membership_add(uuid) TO jarvis_runtime;
GRANT EXECUTE ON FUNCTION jarvis.security_membership_remove(uuid) TO jarvis_runtime;

COMMIT;
