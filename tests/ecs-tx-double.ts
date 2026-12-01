import { Double, type TestOverrides } from "../src/testing/memory-storage";
import type { VerifiedTenantContext } from "../src/contracts/context";
import type {
  CommandOptions,
  PolicyStorage,
  StorageTransaction,
} from "../src/ecs/storage";

export { Double } from "../src/testing/memory-storage";
export type { TestOverrides } from "../src/testing/memory-storage";

/**
 * A complete in-memory adapter whose transactions use the Double's full storage core, with the
 * given members replaced. Use it where a test needs a few scripted storage answers (fixed ids,
 * counted reads, canned query rows): the engine still receives every required member and the
 * declared capabilities, so no test hands it a partial adapter.
 * @param overrides - Members (or a function of the context) laid over the core for each transaction.
 * @param double - The backing store; defaults to a fresh one.
 * @returns The backing Double, now applying the overrides.
 */
export function createTestStorage(
  overrides:
    | TestOverrides
    | ((ctx: VerifiedTenantContext) => TestOverrides) = {},
  double: Double = new Double(),
): Double {
  double.overrides = overrides;
  return double;
}

/** Scripted policy-side behaviour for `createTestPolicyStorage`; each hook may throw to deny. */
export type TestPolicyHooks = Readonly<{
  authenticate?: PolicyStorage["authenticate"];
  featureRead?: (
    context: VerifiedTenantContext,
    permission: string,
    feature: string,
  ) => void | Promise<void>;
  command?: <R extends string | { id: string; payload: unknown }>(
    context: VerifiedTenantContext,
    options: CommandOptions,
    execute: (tx: StorageTransaction) => Promise<R>,
  ) => Promise<R>;
}>;

/**
 * Policy storage over `createTestStorage`: `featureRead` runs the callback in a Double
 * transaction after the optional hook, and `authenticate` / `command` fail unless scripted.
 * @param overrides - Core members to replace, as for `createTestStorage`.
 * @param hooks - Policy-side behaviour.
 * @param double - The backing store; defaults to a fresh one.
 * @returns A complete `PolicyStorage`.
 */
export function createTestPolicyStorage(
  overrides:
    | TestOverrides
    | ((ctx: VerifiedTenantContext) => TestOverrides) = {},
  hooks: TestPolicyHooks = {},
  double: Double = new Double(),
): PolicyStorage {
  createTestStorage(overrides, double);
  return {
    transaction: double.transaction.bind(double),
    authenticate:
      hooks.authenticate ??
      (async () => {
        throw new Error("unexpected authentication");
      }),
    async featureRead(context, permission, feature, work) {
      await hooks.featureRead?.(context, permission, feature);
      return double.transaction(context, work);
    },
    command:
      (hooks.command as PolicyStorage["command"] | undefined) ??
      (async () => {
        throw new Error("unexpected command");
      }),
  };
}
