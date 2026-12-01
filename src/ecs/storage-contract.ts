import { InvariantError } from "./errors";
import type {
  PolicyStorage,
  StorageAdapter,
  StorageCapabilities,
  StorageTransaction,
} from "./storage";
import type { StreamJournal } from "./stream";

/**
 * Every required member of a storage transaction (ecs-core D8). The compile-time check below
 * fails the build when `StorageTransaction` gains a member that is neither listed here nor
 * declared as a capability, so the contract and its validation cannot drift apart.
 */
export const requiredStorageMembers = [
  "lockEntities",
  "matchTargets",
  "initializeComponent",
  "initializePair",
  "query",
  "aggregateQuery",
  "queryPairs",
  "setPair",
  "getPair",
  "removePair",
  "pairTargets",
  "typeEntries",
  "hasResourceAccess",
  "createEntity",
  "loadEntities",
  "flushBatch",
  "createNamedEntity",
  "findNamedEntity",
  "setEntityName",
  "getEntityName",
  "childIds",
  "deleteEntity",
  "archiveEntity",
  "restoreEntity",
  "isArchived",
  "recordHistory",
  "readHistory",
  "entityExists",
  "addTag",
  "hasTag",
  "removeTag",
  "setComponent",
  "getComponent",
  "removeComponent",
  "addEdge",
  "removeEdge",
  "hasEdge",
  "targets",
] as const satisfies readonly Exclude<
  keyof StorageTransaction,
  "capabilities"
>[];

type ExactMembers<T, K extends readonly (keyof T)[]> = [
  Exclude<keyof T, K[number]>,
] extends [never]
  ? true
  : never;

const everyMemberListed: ExactMembers<
  Omit<StorageTransaction, "capabilities">,
  typeof requiredStorageMembers
> = true;

const journalMembers = [
  "bumpStreamVisibility",
  "readStreamHead",
  "publishView",
  "readJournal",
  "issueStreamCursor",
] as const satisfies readonly (keyof StreamJournal)[];

const durableEventsMembers = [
  "enqueue",
] as const satisfies readonly (keyof NonNullable<
  StorageCapabilities["durableEvents"]
>)[];

const featureFlagsMembers = [
  "featureEnabled",
] as const satisfies readonly (keyof NonNullable<
  StorageCapabilities["featureFlags"]
>)[];

const operationAccessMembers = [
  "hasOperationAccess",
] as const satisfies readonly (keyof NonNullable<
  StorageCapabilities["operationAccess"]
>)[];

const membershipAdminMembers = [
  "add",
  "remove",
  "superuserActors",
] as const satisfies readonly (keyof NonNullable<
  StorageCapabilities["membershipAdmin"]
>)[];

const capabilityShapes = {
  durableEvents: durableEventsMembers,
  featureFlags: featureFlagsMembers,
  operationAccess: operationAccessMembers,
  membershipAdmin: membershipAdminMembers,
  streamJournal: journalMembers,
} as const satisfies Partial<
  Record<keyof StorageCapabilities, readonly string[]>
>;

const capabilityKeys = [
  "sqlGrantFiltering",
  "durableEvents",
  "featureFlags",
  "operationAccess",
  "membershipAdmin",
  "extensions",
  "streamJournal",
] as const satisfies readonly (keyof StorageCapabilities)[];

const everyCapabilityListed: ExactMembers<
  StorageCapabilities,
  typeof capabilityKeys
> = true;
const everyJournalMemberListed: ExactMembers<
  StreamJournal,
  typeof journalMembers
> = true;
const everyDurableEventMemberListed: ExactMembers<
  NonNullable<StorageCapabilities["durableEvents"]>,
  typeof durableEventsMembers
> = true;
const everyFeatureFlagMemberListed: ExactMembers<
  NonNullable<StorageCapabilities["featureFlags"]>,
  typeof featureFlagsMembers
> = true;
const everyOperationAccessMemberListed: ExactMembers<
  NonNullable<StorageCapabilities["operationAccess"]>,
  typeof operationAccessMembers
> = true;
const everyMembershipAdminMemberListed: ExactMembers<
  NonNullable<StorageCapabilities["membershipAdmin"]>,
  typeof membershipAdminMembers
> = true;

const knownCapabilities = new Set<string>(capabilityKeys);

const checked = new WeakSet<object>();

const isFunction = (value: unknown): boolean => typeof value === "function";

/** Names of every required member and malformed capability, as `capabilities.x.y` paths. */
function contractGaps(storage: Readonly<Record<string, unknown>>): string[] {
  const gaps: string[] = requiredStorageMembers.filter(
    (name) => !isFunction(storage[name]),
  );
  const capabilities = storage.capabilities;

  if (
    typeof capabilities !== "object" ||
    capabilities === null ||
    Array.isArray(capabilities)
  ) {
    return [...gaps, "capabilities"];
  }

  const declared = capabilities as Readonly<Record<string, unknown>>;

  for (const name of Object.keys(declared)) {
    if (!knownCapabilities.has(name)) {
      gaps.push(`capabilities.${name} (unknown capability)`);
    }
  }

  if (
    declared.sqlGrantFiltering !== undefined &&
    declared.sqlGrantFiltering !== true
  ) {
    gaps.push("capabilities.sqlGrantFiltering (must be true or omitted)");
  }

  if (
    declared.extensions !== undefined &&
    (typeof declared.extensions !== "object" ||
      declared.extensions === null ||
      Array.isArray(declared.extensions))
  ) {
    gaps.push("capabilities.extensions (must be an object)");
  }

  for (const [name, members] of Object.entries(capabilityShapes)) {
    const capability = declared[name];

    if (capability === undefined) {
      continue;
    }

    for (const member of members) {
      if (
        typeof capability !== "object" ||
        capability === null ||
        Array.isArray(capability) ||
        !isFunction((capability as Record<string, unknown>)[member])
      ) {
        gaps.push(`capabilities.${name}.${member}`);
      }
    }
  }

  return gaps;
}

/**
 * Reject a storage transaction that is missing any required member or declares a malformed
 * capability. One InvariantError names every gap, and a transaction object is validated once.
 * There is no fallback for a missing member: history, snapshots, archival and reads either have a
 * real storage implementation or the adapter is refused.
 */
export function assertStorageContract(storage: StorageTransaction): void {
  void everyMemberListed;
  void everyCapabilityListed;
  void everyJournalMemberListed;
  void everyDurableEventMemberListed;
  void everyFeatureFlagMemberListed;
  void everyOperationAccessMemberListed;
  void everyMembershipAdminMemberListed;

  if (checked.has(storage)) {
    return;
  }

  const gaps = contractGaps(storage as unknown as Record<string, unknown>);

  if (gaps.length) {
    throw new InvariantError(
      `storage contract violated: missing ${gaps.join(", ")}`,
    );
  }

  checked.add(storage);
}

/**
 * Reject a storage adapter that is not shaped like one, when it is bound to an engine. Its
 * transactions are validated by `assertStorageContract` as each one is first handed over.
 */
export function assertStorageAdapter(
  storage: StorageAdapter | PolicyStorage,
  policy: boolean,
): void {
  const record = storage as unknown as Record<string, unknown>;
  const names = policy
    ? ["transaction", "authenticate", "featureRead", "command"]
    : ["transaction"];
  const gaps = names.filter((name) => !isFunction(record[name]));

  if (gaps.length) {
    throw new InvariantError(
      `storage adapter contract violated: missing ${gaps.join(", ")}`,
    );
  }
}
