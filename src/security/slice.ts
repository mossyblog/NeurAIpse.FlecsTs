import { defineSlice } from "../index";
import { buildSecurityFeature } from "./admin";
import { registerSecurityDefinitions } from "./data";
import { evaluateSecurityWrite } from "./guards";
import { buildSecurityResolver } from "./policy/resolve";
import { securityPermissions } from "./permissions";
import { buildSecurityRoutes } from "./routes";

/**
 * Security: who may do what. Subjects, roles, cohorts and permissions are entities; this slice grants
 * only the writes security administration makes, resolves managed-access decisions for the platform
 * (`managedPolicy`), and serves the `/api/security/*` operations.
 */
export const securitySlice = defineSlice({
  name: "security",
  permissions: securityPermissions,
  definitions: (registry) => registerSecurityDefinitions(registry),
  guards: (defs, _required, catalogue) => [
    async ({ context, mutation, read, created, effects }) => {
      const decision = await evaluateSecurityWrite(
        { read, created, catalogue, actor: context.actorId },
        defs,
        mutation,
      );

      if (decision.invalidateVisibility) {
        effects.requireVisibilityInvalidation();
      }

      return decision.allowed;
    },
  ],
  managedPolicy: (defs, catalogue) => buildSecurityResolver(defs, catalogue),
  // The one slice that may provision tenant memberships (spec §5.5, D-33); the user lifecycle (`subjects.ts`) calls it.
  provisionsMembership: true,
  setup(ctx) {
    const feature = buildSecurityFeature(ctx);
    ctx.routes(...buildSecurityRoutes(feature));
    return feature;
  },
});
