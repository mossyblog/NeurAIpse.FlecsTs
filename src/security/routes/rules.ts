import { securityRuleRoutes } from "../../contracts/security-rules";
import { AccessError, sliceRoute } from "../../index";
import type { HttpSliceRoute } from "../../index";
import type { SecurityFeature } from "../admin";

/**
 * Bind the ordered access rule operations to their contract descriptors: register, save, remove,
 * reorder, and query rules.
 * @param security - The security slice's feature object.
 * @returns One route per rule operation.
 */
export function buildRuleRoutes(security: SecurityFeature): HttpSliceRoute[] {
  return [
    sliceRoute(securityRuleRoutes.register, async (ctx) =>
      ctx.respond(
        await security.rules.tryRegister(
          ctx.context,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityRuleRoutes.save, async (ctx) => {
      if (ctx.body.ruleId !== ctx.params.ruleId) {
        throw new AccessError("validation_failed");
      }

      return ctx.respond(
        await security.rules.trySave(ctx.context, ctx.body, ctx.idempotencyKey),
      );
    }),
    sliceRoute(securityRuleRoutes.remove, async (ctx) =>
      ctx.respond(
        await security.rules.tryRemove(
          ctx.context,
          ctx.params.ruleId,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityRuleRoutes.reorder, async (ctx) =>
      ctx.respond(
        await security.rules.tryReorder(
          ctx.context,
          ctx.body,
          ctx.idempotencyKey,
        ),
      ),
    ),
    sliceRoute(securityRuleRoutes.query, async (ctx) =>
      ctx.respond(await security.rules.tryQuery(ctx.context, ctx.query)),
    ),
  ];
}
