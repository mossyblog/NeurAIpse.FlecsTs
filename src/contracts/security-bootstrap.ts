import { z } from "zod";
import { labelSchema } from "./security-model";

/**
 * The input of the one-shot `security.bootstrap` command (docs/specs/security-module.md 5.4): the display name of
 * the Subject the seed makes the tenant's first Superuser. The actor is never an input: it is the caller, so the
 * command can only ever promote the actor the seed authenticated as.
 */
export const securityBootstrapPlan = z.object({ name: labelSchema }).strict();

export type SecurityBootstrapPlan = z.infer<typeof securityBootstrapPlan>;
