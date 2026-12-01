BEGIN;

ALTER TABLE jarvis.entities
  ADD COLUMN name text CHECK (name <> '' AND octet_length(name) <= 255 AND strpos(name, '::') = 0),
  ADD COLUMN parent_id uuid,
  ADD CONSTRAINT entities_parent_fk FOREIGN KEY (tenant_id, parent_id)
    REFERENCES jarvis.entities (tenant_id, id) ON DELETE CASCADE,
  ADD CONSTRAINT entities_parent_not_self CHECK (id <> parent_id);

-- The schema owner migrates legacy ChildOf pairs without changing tenant policy.
ALTER TABLE jarvis.entities NO FORCE ROW LEVEL SECURITY;
ALTER TABLE jarvis.edges NO FORCE ROW LEVEL SECURITY;
LOCK TABLE jarvis.edges IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM jarvis.edges WHERE relationship = 'ChildOf'
    GROUP BY tenant_id, source HAVING count(*) > 1
  ) THEN
    RAISE EXCEPTION 'legacy ChildOf edges contain multiple parents';
  END IF;
END
$$;

UPDATE jarvis.entities AS child SET parent_id = edge.target
FROM jarvis.edges AS edge
WHERE edge.tenant_id = child.tenant_id AND edge.source = child.id
  AND edge.relationship = 'ChildOf';

DO $$
BEGIN
  IF EXISTS (
    WITH RECURSIVE ancestors(tenant_id, id, parent_id) AS (
      SELECT tenant_id, id, parent_id FROM jarvis.entities WHERE parent_id IS NOT NULL
      UNION ALL
      SELECT parent.tenant_id, parent.id, parent.parent_id
      FROM jarvis.entities AS parent JOIN ancestors AS child
        ON parent.tenant_id = child.tenant_id AND parent.id = child.parent_id
    ) CYCLE id SET is_cycle USING path
    SELECT 1 FROM ancestors WHERE is_cycle
  ) THEN
    RAISE EXCEPTION 'legacy ChildOf edges contain a cycle';
  END IF;
END
$$;

DELETE FROM jarvis.edges WHERE relationship = 'ChildOf';
ALTER TABLE jarvis.edges
  ADD CONSTRAINT edges_builtin_child_of CHECK (relationship <> 'ChildOf');

ALTER TABLE jarvis.edges FORCE ROW LEVEL SECURITY;
ALTER TABLE jarvis.entities FORCE ROW LEVEL SECURITY;

CREATE UNIQUE INDEX entities_scoped_name
  ON jarvis.entities (tenant_id, parent_id, name) NULLS NOT DISTINCT
  WHERE name IS NOT NULL;

CREATE INDEX entities_child_order ON jarvis.entities (tenant_id, parent_id, id);
COMMIT;
