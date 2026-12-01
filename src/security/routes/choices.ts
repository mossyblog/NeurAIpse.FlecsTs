import { securityChoiceRoutes } from "../../contracts/security-choices";
import { sliceRoute } from "../../index";
import type { HttpSliceRoute } from "../../index";
import type { SecurityFeature } from "../admin";

/**
 * Bind membership choice operations to their contract descriptors: opt-in requests, opt-out
 * declarations, approval decisions, and choice queries.
 * @param security - The security slice's feature object.
 * @returns One route per choice operation.
 */
export function buildChoiceRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    sliceRoute(securityChoiceRoutes.requestOptIn, async (ctx) =>
      ctx.respond(
        await security.choices.tryRequestOptIn(
          ctx.context,
          ctx.params.actor,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityChoiceRoutes.recordOptOut, async (ctx) =>
      ctx.respond(
        await security.choices.tryRecordOptOut(
          ctx.context,
          ctx.params.actor,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityChoiceRoutes.decideApproval, async (ctx) =>
      ctx.respond(
        await security.choices.tryDecideApproval(
          ctx.context,
          { actor: ctx.params.actor, roleId: ctx.params.roleId },
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityChoiceRoutes.query, async (ctx) =>
      ctx.respond(await security.choices.tryQuery(ctx.context, ctx.query)),
    ),
  ];
}
