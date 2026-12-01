import { securityDiscoveryRoutes } from "../../contracts/security-discovery";
import { securityMeRoutes } from "../../contracts/security-me";
import { sliceRoute } from "../../index";
import type { HttpSliceRoute } from "../../index";
import type { SecurityFeature } from "../admin";

function withStringLimit<T extends { limit?: number }>(
  query: T,
): Omit<T, "limit"> & { limit?: string } {
  const { limit, ...rest } = query;

  return limit === undefined ? rest : { ...rest, limit: String(limit) };
}

/** Bind subject facts and entity detail routes. */
function buildDetailRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    sliceRoute(securityDiscoveryRoutes.factsSave, async (ctx) =>
      ctx.respond(
        await security.subjects.trySaveFacts(
          ctx.context,
          ctx.params.actor,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityDiscoveryRoutes.roleDetail, async (ctx) =>
      ctx.respond(await security.roles.tryRead(ctx.context, ctx.params.roleId)),
    ),
    sliceRoute(securityDiscoveryRoutes.cohortDetail, async (ctx) =>
      ctx.respond(
        await security.cohorts.tryRead(ctx.context, ctx.params.cohortId),
      ),
    ),
    sliceRoute(securityDiscoveryRoutes.subjectDetail, async (ctx) =>
      ctx.respond(
        await security.subjects.tryRead(ctx.context, ctx.params.actor),
      ),
    ),
  ];
}

/** Bind module access, interactive check, attention, search, hypothetical preview, and audit routes. */
function buildInspectionRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    sliceRoute(securityMeRoutes.self, async (ctx) =>
      ctx.respond(await security.me.tryInspect(ctx.context)),
    ),
    sliceRoute(securityDiscoveryRoutes.moduleAccess, async (ctx) =>
      ctx.respond(
        await security.modules.tryRead(ctx.context, {
          module: ctx.params.module,
        }),
      ),
    ),
    sliceRoute(securityDiscoveryRoutes.accessCheck, async (ctx) =>
      ctx.respond(await security.access.tryCheck(ctx.context, ctx.body)),
    ),
    sliceRoute(securityDiscoveryRoutes.attention, async (ctx) =>
      ctx.respond(await security.attention.tryQuery(ctx.context)),
    ),
    sliceRoute(securityDiscoveryRoutes.search, async (ctx) =>
      ctx.respond(
        await security.search.tryQuery(ctx.context, withStringLimit(ctx.query)),
      ),
    ),
    sliceRoute(securityDiscoveryRoutes.hypotheticalPreview, async (ctx) =>
      ctx.respond(
        await security.preview.tryHypothetical(ctx.context, ctx.body),
      ),
    ),
    sliceRoute(securityDiscoveryRoutes.audit, async (ctx) =>
      ctx.respond(
        await security.audit.tryQuery(ctx.context, withStringLimit(ctx.query)),
      ),
    ),
  ];
}

/**
 * Bind security v3 discovery, inspection, facts, interactive check, attention, search,
 * hypothetical preview, and audit routes to their contract descriptors.
 * @param security - The security slice's feature object.
 * @returns One route per discovery operation.
 */
export function buildDiscoveryRoutes(
  security: SecurityFeature,
): HttpSliceRoute[] {
  return [...buildDetailRoutes(security), ...buildInspectionRoutes(security)];
}
