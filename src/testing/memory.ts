import { idempotencyKeySchema, tenantIdSchema } from "../contracts/context";
import type { VerifiedTenantContext } from "../contracts/context";
import { AccessError, InvariantError } from "../ecs/errors";
import type { PolicyStorage, StorageTransaction } from "../ecs/storage";
import {
  canonicalInput,
  executeMemoryReceipt,
  retryMemoryCommand,
} from "./memory-receipts";
import { Double, type MemoryExtensionFactory } from "./memory-storage";

/** What an actor may do: a list of permissions, or `"all"`. */
export type TestGrant = readonly string[] | "all";

/** The knobs the in-memory policy storage exposes to a test. */
export type MemoryPolicyControls = Readonly<{
  /** Add permissions to an actor (all of them when called with none). */
  grant(actorId: string, ...permissions: string[]): void;
  /** Remove listed permissions from an actor granted a list; with none, remove membership entirely. */
  revoke(actorId: string, ...permissions: string[]): void;
  /** Turn a feature flag on or off for the tenant. */
  setFeature(feature: string, enabled: boolean): void;
  /** End an actor's session: every later authentication, including a stream's recheck, is `unauthenticated`. */
  signOut(actorId: string): void;
}>;

type PolicyState = Readonly<{
  permitted: Map<string, TestGrant>;
  enabled: Set<string>;
  disabled: Set<string>;
  signedOut: Set<string>;
  features: readonly string[] | "all";
  tenant: string;
}>;

function isFeatureEnabled(state: PolicyState, feature: string): boolean {
  return state.features === "all"
    ? !state.disabled.has(feature)
    : state.enabled.has(feature);
}

function requireMembership(
  state: PolicyState,
  context: VerifiedTenantContext,
): TestGrant {
  if (state.signedOut.has(context.actorId)) {
    throw new AccessError("unauthenticated");
  }

  const grant =
    context.tenantId === state.tenant
      ? state.permitted.get(context.actorId)
      : undefined;

  if (!grant) {
    throw new AccessError("membership_revoked");
  }

  return grant;
}

function authorizePolicy(
  state: PolicyState,
  context: VerifiedTenantContext,
  permission: string,
  feature: string,
): void {
  const grant = requireMembership(state, context);

  if (grant !== "all" && !grant.includes(permission)) {
    throw new AccessError("forbidden");
  }

  if (!isFeatureEnabled(state, feature)) {
    throw new AccessError("feature_disabled");
  }
}

function decoratePolicyCapabilities(
  state: PolicyState,
  raw: StorageTransaction,
  context: VerifiedTenantContext,
): StorageTransaction {
  return {
    ...raw,
    capabilities: {
      ...raw.capabilities,
      featureFlags: {
        featureEnabled: async (name) => isFeatureEnabled(state, name),
      },
      operationAccess: {
        async hasOperationAccess(permission, feature) {
          try {
            authorizePolicy(state, context, permission, feature);
            return true;
          } catch (error) {
            if (error instanceof AccessError) {
              return false;
            }

            throw error;
          }
        },
      },
    },
  };
}

function createPolicyControls(state: PolicyState): MemoryPolicyControls {
  return {
    grant(actorId, ...permissions) {
      const current = state.permitted.get(actorId);
      state.permitted.set(
        actorId,
        !permissions.length || current === "all"
          ? "all"
          : [...(current ?? []), ...permissions],
      );
    },
    revoke(actorId, ...permissions) {
      const current = state.permitted.get(actorId);

      if (!permissions.length || current === undefined) {
        state.permitted.delete(actorId);
        return;
      }

      if (current === "all") {
        throw new InvariantError(
          "an actor granted every permission can only lose its membership; grant a list to revoke one permission",
        );
      }

      state.permitted.set(
        actorId,
        current.filter((held) => !permissions.includes(held)),
      );
    },
    setFeature(feature, on) {
      if (on) {
        state.enabled.add(feature);
        state.disabled.delete(feature);
      } else {
        state.enabled.delete(feature);
        state.disabled.add(feature);
      }
    },
    signOut: (actorId) => state.signedOut.add(actorId),
  };
}

/**
 * In-memory `PolicyStorage` for module tests: the engine's own test double plus the policy the real
 * adapter enforces, in the same order and with the same codes. A credential names an actor; a command
 * needs a membership (`membership_revoked`), then the permission (`forbidden`) then the feature (`feature_disabled`); an idempotency key is a
 * receipt that replays without executing and conflicts when its input differs.
 * @param credentials - Actor id per credential.
 * @param grants - Initial permissions per actor id.
 * @param features - Initial enabled features, or `"all"`.
 * @param tenant - The tenant the supplied memberships and flags belong to.
 * @returns The storage and its controls.
 */
export function createMemoryPolicyStorage(
  credentials: Readonly<Record<string, string>>,
  grants: ReadonlyMap<string, TestGrant>,
  features: readonly string[] | "all",
  tenant: string,
  extensions?: MemoryExtensionFactory,
): { storage: PolicyStorage; controls: MemoryPolicyControls } {
  const double = new Double();
  double.extensions = extensions;
  const state: PolicyState = {
    permitted: structuredClone(new Map(grants)),
    enabled: new Set(features === "all" ? [] : features),
    disabled: new Set<string>(),
    signedOut: new Set<string>(),
    features,
    tenant,
  };
  const authorize = (
    context: VerifiedTenantContext,
    permission: string,
    feature: string,
  ) => authorizePolicy(state, context, permission, feature);

  double.decorate = (raw, context) =>
    decoratePolicyCapabilities(state, raw, context);

  const storage: PolicyStorage = {
    transaction(context, work) {
      return double.transaction(context, async (tx) => {
        requireMembership(state, context);
        return work(tx);
      });
    },
    async authenticate(credential, selectedTenant) {
      const actorId = Object.hasOwn(credentials, credential)
        ? credentials[credential]
        : undefined;

      if (!actorId || state.signedOut.has(actorId)) {
        throw new AccessError("unauthenticated");
      }

      return Object.freeze({
        tenantId: tenantIdSchema.parse(selectedTenant),
        actorId,
      }) as VerifiedTenantContext;
    },
    featureRead(context, permission, feature, work) {
      return double.transaction(context, async (raw) => {
        authorize(context, permission, feature);
        return work(raw);
      });
    },
    command: memoryCommand(double, authorize),
  };
  return { storage, controls: createPolicyControls(state) };
}

/** Build the common receipt and retry path, with optional fixture authorization and instrumentation. */
export function memoryCommand(
  double: Double,
  authorize: (
    context: VerifiedTenantContext,
    permission: string,
    feature: string,
  ) => void = () => undefined,
  wrap: (tx: StorageTransaction) => StorageTransaction = (tx) => tx,
): PolicyStorage["command"] {
  return async (context, options, execute) => {
    idempotencyKeySchema.parse(options.key);
    const slot = JSON.stringify([
      context.actorId,
      options.command,
      options.key,
    ]);
    const input = canonicalInput(options.input);
    return retryMemoryCommand(() =>
      double.run(context, async (tx, receipts) => {
        const raw = wrap(tx);
        authorize(context, options.permission, options.feature);

        if (!(await options.checkInput(raw))) {
          throw new AccessError("forbidden");
        }

        return executeMemoryReceipt(
          raw,
          receipts,
          slot,
          input,
          options,
          execute,
        );
      }),
    );
  };
}
