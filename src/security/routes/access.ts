import {
  securityAssignmentRoutes,
  securityDelegationRoutes,
  securityHoldRoutes,
} from "../../contracts/security-assignments";
import { securityCohortRoutes } from "../../contracts/security-cohorts";
import { securityRoleRoutes } from "../../contracts/security-roles";
import { sliceRoute } from "../../index";
import type { HttpSliceRoute } from "../../index";
import type { SecurityFeature } from "../admin";

/** Bind role and cohort registration routes. */
function buildRegistrationRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    sliceRoute(securityRoleRoutes.register, async (ctx) =>
      ctx.respond(
        await security.roles.tryRegister(
          ctx.context,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityCohortRoutes.register, async (ctx) =>
      ctx.respond(
        await security.cohorts.tryRegister(
          ctx.context,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
  ];
}

/** Bind role assignment, direct hold, and delegation ceiling routes. */
function buildSubjectAccessRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    sliceRoute(securityAssignmentRoutes.save, async (ctx) =>
      ctx.respond(
        await security.assignments.trySave(
          ctx.context,
          ctx.params.actor,
          ctx.params.roleId,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityAssignmentRoutes.remove, async (ctx) =>
      ctx.respond(
        await security.assignments.tryRemove(
          ctx.context,
          ctx.params.actor,
          ctx.params.roleId,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityHoldRoutes.save, async (ctx) =>
      ctx.respond(
        await security.holds.trySave(
          ctx.context,
          ctx.params.actor,
          ctx.params.action,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityHoldRoutes.remove, async (ctx) =>
      ctx.respond(
        await security.holds.tryRemove(
          ctx.context,
          ctx.params.actor,
          ctx.params.action,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityDelegationRoutes.save, async (ctx) =>
      ctx.respond(
        await security.delegations.trySave(
          ctx.context,
          ctx.params.actor,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
  ];
}

/**
 * Bind the access operations to their contract descriptors: register a role or a cohort, give and take a role, give and take a
 * direct hold, and save a ceiling. Every one is an authorized, idempotent command of the security feature.
 * @param security - The security slice's feature object.
 * @returns One route per operation.
 */
export function buildAccessRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    ...buildRegistrationRoutes(security),
    ...buildSubjectAccessRoutes(security),
  ];
}
