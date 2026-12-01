import { z } from "zod";

/**
 * Canonical form of an entity id. Postgres `uuid` compares case-insensitively
 * while JS Map/Set keys do not, so every id is lowercased at the boundary.
 * @param id - A UUID string in any case.
 * @returns The lowercase UUID.
 */
export function canonicalEntityId(id: string): string {
  return id.toLowerCase();
}

/** Entity IDs are UUIDs, canonicalised to lowercase. IDs identify domain entities, not component values. */
export const entityIdSchema = z.string().uuid().transform(canonicalEntityId);
export type EntityId = z.infer<typeof entityIdSchema>;
export const tenantIdSchema = z.string().uuid();
export const actorIdSchema = z.string().uuid();
/** Provisioned membership marker for switching to the configured policy resolver. */
export const managedAccessMarker = "security.managed";

/** A selector supplied by a caller is untrusted until membership is verified. */
export const tenantSelectionHeadersSchema = z
  .object({
    "x-tenant-id": tenantIdSchema,
  })
  .passthrough();

declare const verifiedContext: unique symbol;
/** Server-only evidence of a verified session and current tenant membership.
 * This type is not validation or authorisation; only trusted authentication code
 * may establish it. Never construct it from a request body or headers alone.
 */
export type VerifiedTenantContext = Readonly<{
  actorId: z.infer<typeof actorIdSchema>;
  tenantId: z.infer<typeof tenantIdSchema>;
  expiresAt?: number;
  [verifiedContext]: true;
}>;

export const idempotencyKeySchema = z
  .string()
  .min(1)
  .max(255)
  .regex(/^[\x21-\x7e]+$/);

export const idempotentRequestHeadersSchema =
  tenantSelectionHeadersSchema.extend({
    "idempotency-key": idempotencyKeySchema,
  });
