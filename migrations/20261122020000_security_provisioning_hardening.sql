-- Security membership provisioning hardening:
--   1. Reject removing an active Superuser directly in jarvis.security_membership_remove (SQLSTATE JS003).
--   2. Delete the target actor's jarvis.resource_grants rows on removal, backed by a runtime-scoped
--      grant_actor policy, a restrictive self-delete fence for jarvis_provisioner, and least-privilege
--      SELECT + DELETE grants on jarvis.resource_grants to jarvis_provisioner.
-- Append-only forward migration (20261122010000_security_membership_provisioning.sql is untouched).

BEGIN;

-- Scope grant_actor to jarvis_runtime so the provisioner can delete another actor's resource_grants
-- while jarvis_runtime remains restricted to its own rows (mirrors membership_actor in 20261122010000).
ALTER POLICY grant_actor ON jarvis.resource_grants TO jarvis_runtime;

-- Row-level fence on top of the table grants: the provisioner can never delete the caller's own grants.
CREATE POLICY resource_grant_provisioner_delete ON jarvis.resource_grants AS RESTRICTIVE
  FOR DELETE TO jarvis_provisioner
  USING (actor_id <> nullif(current_setting('jarvis.actor_id', true), '')::uuid);

-- SELECT is required alongside DELETE for WHERE-clause filtering on tenant_id and actor_id.
GRANT SELECT, DELETE ON jarvis.resource_grants TO jarvis_provisioner;

CREATE OR REPLACE FUNCTION jarvis.security_membership_remove(p_actor uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, jarvis, pg_temp
AS $$
DECLARE
  v_tenant uuid := nullif(current_setting('jarvis.tenant_id', true), '')::uuid;
  v_caller uuid := nullif(current_setting('jarvis.actor_id', true), '')::uuid;
  v_removed boolean;
BEGIN
  IF v_tenant IS NULL OR v_caller IS NULL OR p_actor IS NULL OR NOT EXISTS (
    SELECT 1 FROM jarvis.security_superuser_actors() AS holder(actor_id) WHERE holder.actor_id = v_caller
  ) THEN
    RAISE EXCEPTION 'security_membership_remove: the caller is not an active Superuser' USING ERRCODE = 'JS001';
  END IF;

  IF p_actor = v_caller THEN
    RAISE EXCEPTION 'security_membership_remove: a caller cannot remove its own membership' USING ERRCODE = 'JS002';
  END IF;

  IF EXISTS (
    SELECT 1 FROM jarvis.security_superuser_actors() AS holder(actor_id) WHERE holder.actor_id = p_actor
  ) THEN
    RAISE EXCEPTION 'security_membership_remove: cannot remove an active Superuser' USING ERRCODE = 'JS003';
  END IF;

  DELETE FROM jarvis.resource_grants WHERE tenant_id = v_tenant AND actor_id = p_actor;
  DELETE FROM jarvis.memberships WHERE tenant_id = v_tenant AND actor_id = p_actor;
  v_removed := FOUND;

  RETURN v_removed;
END
$$;

ALTER FUNCTION jarvis.security_membership_remove(uuid) OWNER TO jarvis_provisioner;

REVOKE ALL ON FUNCTION jarvis.security_membership_remove(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION jarvis.security_membership_remove(uuid) TO jarvis_runtime;

COMMIT;
