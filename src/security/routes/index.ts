import { securityCohortRoutes } from "../../contracts/security-cohorts";
import { securityMaintenanceRoutes } from "../../contracts/security-maintenance";
import { securityCatalogueRoutes } from "../../contracts/security-read";
import { securityRoleRoutes } from "../../contracts/security-roles";
import { securitySubjectRoutes } from "../../contracts/security-subjects";
import { AccessError, sliceRoute } from "../../index";
import type { HttpSliceRoute } from "../../index";
import type { SecurityFeature } from "../admin";
import { sameActor } from "../shared/entities";
import { buildAccessRoutes } from "./access";
import { buildChoiceRoutes } from "./choices";
import { buildDiscoveryRoutes } from "./discovery";
import { buildReadRoutes } from "./read";
import { buildRuleRoutes } from "./rules";
import { wireDecision } from "./wire";

export { wireDecision } from "./wire";

/** Bind explain, preview, save role, save cohort, and suspend routes. */
function buildCoreRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    sliceRoute(securitySubjectRoutes.explain, async (ctx) =>
      ctx.respond(
        wireDecision(
          await security.subjects.tryExplain(ctx.context, ctx.params.actor),
        ),
      ),
    ),
    sliceRoute(securitySubjectRoutes.preview, async (ctx) =>
      ctx.respond(
        wireDecision(
          await security.subjects.tryPreview(
            ctx.context,
            ctx.params.actor,
            ctx.body,
          ),
        ),
      ),
    ),
    sliceRoute(securityRoleRoutes.save, async (ctx) => {
      if (ctx.body.roleId !== ctx.params.roleId) {
        throw new AccessError("validation_failed");
      }

      return ctx.respond(
        await security.roles.trySave(ctx.context, ctx.body, ctx.idempotencyKey),
      );
    }),
    sliceRoute(securityCohortRoutes.save, async (ctx) => {
      if (ctx.body.cohortId !== ctx.params.cohortId) {
        throw new AccessError("validation_failed");
      }

      return ctx.respond(
        await security.cohorts.trySave(
          ctx.context,
          ctx.body,
          ctx.idempotencyKey,
        ),
      );
    }),
    sliceRoute(securitySubjectRoutes.suspend, async (ctx) => {
      if (!sameActor(ctx.body.actor, ctx.params.actor)) {
        throw new AccessError("validation_failed");
      }

      return ctx.respond(
        await security.subjects.trySuspend(
          ctx.context,
          ctx.body,
          ctx.idempotencyKey,
        ),
      );
    }),
  ];
}

/** Bind subject lifecycle, permission catalogue, and container repair routes. */
function buildLifecycleRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    sliceRoute(securitySubjectRoutes.save, async (ctx) =>
      ctx.respond(
        await security.subjects.trySave(
          ctx.context,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securitySubjectRoutes.query, async (ctx) =>
      ctx.respond(await security.subjects.tryQuery(ctx.context, ctx.query)),
    ),
    sliceRoute(securitySubjectRoutes.offboard, async (ctx) =>
      ctx.respond(
        await security.subjects.tryOffboard(
          ctx.context,
          ctx.params.actor,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityCatalogueRoutes.query, async (ctx) =>
      ctx.respond(await security.catalogue.tryQuery(ctx.context)),
    ),
    sliceRoute(securityMaintenanceRoutes.repair, async (ctx) =>
      ctx.respond(
        await security.maintenance.tryRepair(
          ctx.context,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
  ];
}

/**
 * Bind the security administration operations to their contract descriptors.
 * @param security - The security slice's feature object.
 * @returns One route per operation.
 */
export function buildSecurityRoutes(
  security: SecurityFeature,
): HttpSliceRoute[] {
  return [
    ...buildCoreRoutes(security),
    ...buildLifecycleRoutes(security),
    ...buildAccessRoutes(security),
    ...buildReadRoutes(security),
    ...buildRuleRoutes(security),
    ...buildChoiceRoutes(security),
    ...buildDiscoveryRoutes(security),
  ];
}
