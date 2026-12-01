-- Migrate existing grants without changing their authorization meaning.
ALTER TABLE jarvis.customer_invoice_grants RENAME TO resource_grants;
ALTER TABLE jarvis.resource_grants RENAME COLUMN customer_id TO resource_id;
ALTER TABLE jarvis.resource_grants ADD COLUMN permission text NOT NULL DEFAULT 'invoice.create';
ALTER TABLE jarvis.resource_grants DROP CONSTRAINT customer_invoice_grants_pkey;
ALTER TABLE jarvis.resource_grants ADD PRIMARY KEY (tenant_id, actor_id, resource_id, permission);
ALTER TABLE jarvis.resource_grants ALTER COLUMN permission DROP DEFAULT;
