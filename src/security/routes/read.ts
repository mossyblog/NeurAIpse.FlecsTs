import { securityCohortRoutes } from "../../contracts/security-cohorts";
import { securityHolderRoutes } from "../../contracts/security-read";
import { securityRoleRoutes } from "../../contracts/security-roles";
import { sliceRoute } from "../../index";
import type { HttpSliceRoute } from "../../index";
import type { SecurityFeature } from "../admin";

/**
 * Bind the read models to their contract descriptors: querying roles and cohorts, and the holders of an action.
 * @param security - The security slice's feature object.
 * @returns One route per read.
 */
export function buildReadRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    sliceRoute(securityRoleRoutes.query, async (ctx) =>
      ctx.respond(await security.roles.tryQuery(ctx.context, ctx.query)),
    ),
    sliceRoute(securityCohortRoutes.query, async (ctx) =>
      ctx.respond(await security.cohorts.tryQuery(ctx.context, ctx.query)),
    ),
    sliceRoute(securityHolderRoutes.query, async (ctx) =>
      ctx.respond(
        await security.holders.tryQuery(
          ctx.context,
          ctx.params.action,
          ctx.query,
        ),
      ),
    ),
  ];
}
