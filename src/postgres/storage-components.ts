import { InvariantError } from "../ecs/errors";
import type { StorageTransaction } from "../ecs/storage";
import { creationOrder } from "./query";
import { tenantQuery } from "./tenant-query";
import type { TenantScope } from "./tenant-query";

/**
 * Component value storage.
 * @param scope - Transaction client and tenant.
 * @returns The component methods.
 */
export function componentStorage(
  scope: TenantScope,
): Pick<
  StorageTransaction,
  "initializeComponent" | "setComponent" | "getComponent" | "removeComponent"
> {
  const q = tenantQuery(scope);
  return {
    async initializeComponent(id, component, value) {
      const result = await q(
        `INSERT INTO jarvis.components (tenant_id,entity_id,name,value) VALUES ($1,$2,$3,$4::jsonb)
         ON CONFLICT (tenant_id,entity_id,name) DO NOTHING`,
        [id, component, JSON.stringify(value)],
      );
      return !!result.rowCount;
    },
    /**
     * Write a component value.
     * @param id - Entity identity.
     * @param name - Component name.
     * @param value - Value to store.
     * @returns A promise resolving when the value has been written.
     */
    async setComponent(id, name, value) {
      await q(
        "INSERT INTO jarvis.components (tenant_id,entity_id,name,value) VALUES ($1,$2,$3,$4::jsonb) ON CONFLICT (tenant_id,entity_id,name) DO UPDATE SET value=excluded.value",
        [id, name, JSON.stringify(value)],
      );
    },
    /**
     * Read a component value.
     * @param id - Entity identity.
     * @param name - Component name.
     * @returns A promise resolving to the stored value, or undefined if absent.
     */
    async getComponent(id, name) {
      return (
        await q(
          "SELECT value FROM jarvis.components WHERE tenant_id=$1 AND entity_id=$2 AND name=$3",
          [id, name],
        )
      ).rows[0]?.value;
    },
    /**
     * Remove a component value.
     * @param id - Entity identity.
     * @param name - Component name.
     * @returns A promise resolving when the component has been removed.
     */
    async removeComponent(id, name) {
      await q(
        "DELETE FROM jarvis.components WHERE tenant_id=$1 AND entity_id=$2 AND name=$3",
        [id, name],
      );
    },
  };
}

/**
 * Tag membership storage.
 * @param scope - Transaction client and tenant.
 * @returns The tag methods.
 */
export function tagStorage(
  scope: TenantScope,
): Pick<StorageTransaction, "addTag" | "hasTag" | "removeTag"> {
  const q = tenantQuery(scope);
  return {
    /**
     * Attach a tag to an entity.
     * @param id - Entity identity.
     * @param tag - Tag name.
     * @returns Whether this insert created a tag membership.
     */
    async addTag(id, tag) {
      return !!(
        await q(
          "INSERT INTO jarvis.tags (tenant_id,entity_id,name) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
          [id, tag],
        )
      ).rowCount;
    },
    /**
     * Check for an entity tag.
     * @param id - Entity identity.
     * @param tag - Tag name.
     * @returns A promise resolving to whether the tag exists.
     */
    async hasTag(id, tag) {
      return !!(
        await q(
          "SELECT 1 FROM jarvis.tags WHERE tenant_id=$1 AND entity_id=$2 AND name=$3",
          [id, tag],
        )
      ).rowCount;
    },
    /**
     * Remove an entity tag.
     * @param id - Entity identity.
     * @param tag - Tag name.
     * @returns A promise resolving when the tag has been removed.
     */
    async removeTag(id, tag) {
      await q(
        "DELETE FROM jarvis.tags WHERE tenant_id=$1 AND entity_id=$2 AND name=$3",
        [id, tag],
      );
    },
  };
}

/**
 * Component-pair value storage (a component whose value is keyed by a target entity).
 * @param scope - Transaction client and tenant.
 * @returns The pair methods.
 */
export function pairStorage(
  scope: TenantScope,
): Pick<
  StorageTransaction,
  | "initializePair"
  | "queryPairs"
  | "setPair"
  | "getPair"
  | "removePair"
  | "pairTargets"
> {
  const q = tenantQuery(scope);
  return {
    async initializePair(source, component, target, value) {
      const result = await q(
        `INSERT INTO jarvis.pair_values (tenant_id,source,component,target,value) VALUES ($1,$2,$3,$4,$5::jsonb)
         ON CONFLICT (tenant_id,source,component,target) DO NOTHING`,
        [source, component, target, JSON.stringify(value)],
      );
      return !!result.rowCount;
    },
    async queryPairs(component, affected) {
      return (
        await q(
          `SELECT source, target, value FROM jarvis.pair_values
             WHERE tenant_id=$1 AND component=$2
             ${affected ? "AND (source=ANY($3::uuid[]) OR target=ANY($3::uuid[]))" : ""}
             ORDER BY source, target`,
          affected ? [component, affected] : [component],
        )
      ).rows.map((row) => ({
        source: row.source,
        target: row.target,
        value: row.value,
      }));
    },
    async setPair(source, component, target, value) {
      await q(
        "INSERT INTO jarvis.pair_values (tenant_id,source,component,target,value) VALUES ($1,$2,$3,$4,$5::jsonb) ON CONFLICT (tenant_id,source,component,target) DO UPDATE SET value=excluded.value",
        [source, component, target, JSON.stringify(value)],
      );
    },
    async getPair(source, component, target) {
      return (
        await q(
          "SELECT value FROM jarvis.pair_values WHERE tenant_id=$1 AND source=$2 AND component=$3 AND target=$4",
          [source, component, target],
        )
      ).rows[0]?.value;
    },
    async removePair(source, component, target) {
      await q(
        "DELETE FROM jarvis.pair_values WHERE tenant_id=$1 AND source=$2 AND component=$3 AND target=$4",
        [source, component, target],
      );
    },
    async pairTargets(source, component) {
      const { rows } = await q(
        `SELECT pair.target, target.creation_ordinal FROM jarvis.pair_values AS pair
         JOIN jarvis.entities AS target ON target.tenant_id=pair.tenant_id AND target.id=pair.target
         WHERE pair.tenant_id=$1 AND pair.source=$2 AND pair.component=$3
         ORDER BY ${creationOrder("target")}`,
        [source, component],
      );

      if (rows.filter((row) => row.creation_ordinal === null).length > 1) {
        throw new InvariantError("ambiguous legacy pair ordering");
      }

      return rows.map((row) => row.target);
    },
  };
}
