import type { EntityId } from "../contracts/context";
import { findInherited, hasInherited } from "./inheritance";

/**
 * Whether any base identity holds the thing asked for, in the one shared IsA order
 * (`inheritance.ts`), so it resolves the same source as `inheritedValue`. Direct-only
 * ownership never calls this.
 */
export async function inheritedMembership(
  source: EntityId,
  directlyContains: (id: EntityId) => Promise<boolean>,
  bases: (id: EntityId) => Promise<readonly EntityId[]>,
): Promise<boolean> {
  return hasInherited(source, { bases }, directlyContains);
}

/** Find a value on a base in the one shared IsA order, visiting each base once. */
export async function inheritedValue<T>(
  source: EntityId,
  valueAt: (id: EntityId) => Promise<T | undefined>,
  bases: (id: EntityId) => Promise<readonly EntityId[]>,
): Promise<T | undefined> {
  return findInherited(source, { bases }, valueAt);
}
