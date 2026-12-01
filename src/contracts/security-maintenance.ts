import { z } from "zod";
import { commonErrors, defineRoute } from "./routes";
import { securityReceiptSchema } from "./security";

/**
 * Contract of the container repair (docs/specs/security-module.md D-67). The command takes no input: the four path
 * segments it tags and revives are fixed by the module, never chosen by the caller.
 */

/** The body of `POST /api/security/maintenance/containers`: empty. */
export const securityContainersRepairPlan = z.object({}).strict();

export const securityMaintenanceRoutes = Object.freeze({
  repair: defineRoute({
    name: "security.maintenance.repair",
    method: "POST",
    path: "/api/security/maintenance/containers",
    idempotent: true,
    body: securityContainersRepairPlan,
    successStatus: 200,
    response: securityReceiptSchema,
    errors: { ...commonErrors, idempotency_conflict: 409 },
    permission: "security.containers.repair",
  }),
});

export type SecurityContainersRepairPlan = z.input<
  typeof securityContainersRepairPlan
>;
