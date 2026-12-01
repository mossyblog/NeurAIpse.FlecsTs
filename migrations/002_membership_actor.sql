-- Restrict membership metadata to the current actor within the tenant.
-- Features intentionally remain tenant-wide policy configuration.
CREATE POLICY membership_actor ON jarvis.memberships AS RESTRICTIVE
  USING (actor_id = nullif(current_setting('jarvis.actor_id', true), '')::uuid)
  WITH CHECK (actor_id = nullif(current_setting('jarvis.actor_id', true), '')::uuid);
