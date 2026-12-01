import { Wildcard } from "./query";
import type { QueryId } from "./query";
import type { EntityId } from "../contracts/context";
import type { Entity } from "./transaction";

/** Durable ID of a concrete pair endpoint (handle or raw ID). */
export function endpointId(endpoint: Entity | EntityId): EntityId {
  return typeof endpoint === "string" ? endpoint : endpoint.id;
}

/** Compare definitions and concrete or wildcard pair targets. */
export function overlaps(first: QueryId, second: QueryId): boolean {
  if (first.kind !== "pair" || second.kind !== "pair") {
    return first === second;
  }

  if (first.definition !== second.definition) {
    return false;
  }

  if (first.target === Wildcard || second.target === Wildcard) {
    return true;
  }

  return endpointId(first.target) === endpointId(second.target);
}
