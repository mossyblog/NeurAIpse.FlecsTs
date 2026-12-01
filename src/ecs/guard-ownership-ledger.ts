import type { Definition, Relationship, Tag } from "./definition";
import { InvariantError } from "./errors";
import type { Registry } from "./registry";
import { sliceScope } from "./slice-scope";

/** What the engine knows about who owns what, built while the slices register. */
export type GuardOwnership = Readonly<{
  definitionOwner(definition: Definition): string | undefined;
  shared(definition: Definition): boolean;
  viewOwner(view: string): string | undefined;
  structural(relationship: Relationship): boolean;
  carriers(): readonly (readonly [Definition, string])[];
  parentGuards(): readonly (readonly [Tag, string])[];
}>;

/** Nothing owned: every definition write is forbidden. The default for `composeSliceGuards`. */
export const unowned: GuardOwnership = Object.freeze({
  definitionOwner: () => undefined,
  shared: () => false,
  viewOwner: () => undefined,
  structural: () => false,
  carriers: () => [],
  parentGuards: () => [],
});

type ActiveRegistration = Readonly<{
  shared: Set<Definition>;
  protected: Set<Definition>;
}>;

/** Scoped strictly to the synchronous `ledger.register` call currently executing. */
let activeRegistration: ActiveRegistration | undefined;

/**
 * Declare, from inside a slice's `definitions`, that the definition it just registered is shared
 * across slices (a platform component like `Version`) so entity owners decide writes to it.
 */
export function shareDefinition<D extends Definition>(definition: D): D {
  activeRegistration?.shared.add(definition);
  return definition;
}

/**
 * Declare, from inside a slice's `definitions`, that the tag marks a protected parent whose
 * children only the owning slice may attach, detach, rename, or destruct (ecs-core.md D12).
 */
export function protectChildren<T extends Tag>(tag: T): T {
  activeRegistration?.protected.add(tag);
  return tag;
}

/** Who owns what, recorded while the slices register. */
export type OwnershipLedger = Readonly<{
  register<T>(slice: string, registry: Registry, register: () => T): T;
  claimViews(slice: string, prefixes: readonly string[]): void;
  readonly ownership: GuardOwnership;
}>;

function recordNewDefinitions(
  slice: string,
  registry: Registry,
  before: ReadonlySet<Definition>,
  current: ActiveRegistration,
  owners: Map<Definition, string>,
  commons: Set<Definition>,
  guardians: Map<Tag, string>,
): void {
  for (const definition of registry.definitionsInOrder()) {
    if (before.has(definition)) {
      continue;
    }

    if (current.shared.has(definition)) {
      commons.add(definition);
    } else {
      owners.set(definition, slice);
    }

    if (current.protected.has(definition)) {
      if (definition.kind !== "tag" || commons.has(definition)) {
        throw new InvariantError(
          `slice ${slice} protects the children of ${definition.name}, which is not a tag it owns`,
        );
      }

      guardians.set(definition, slice);
    }
  }
}

function claimSliceViews(
  slice: string,
  prefixes: readonly string[],
  views: Map<string, string>,
): void {
  for (const prefix of prefixes) {
    if (!/^[A-Za-z][A-Za-z0-9._-]*:$/.test(prefix)) {
      throw new InvariantError(
        `slice ${slice} declares an invalid view prefix: ${prefix}`,
      );
    }

    for (const [other, owner] of views) {
      if (other.startsWith(prefix) || prefix.startsWith(other)) {
        throw new InvariantError(
          `view prefix ${prefix} of slice ${slice} overlaps ${other} of slice ${owner}`,
        );
      }
    }

    views.set(prefix, slice);
  }
}

/** Start recording ownership across slice registrations. */
export function createOwnershipLedger(
  structural: readonly Relationship[],
): OwnershipLedger {
  const owners = new Map<Definition, string>();
  const commons = new Set<Definition>();
  const guardians = new Map<Tag, string>();
  const views = new Map<string, string>();
  const engineOwned = new Set<Definition>(structural);

  return Object.freeze({
    register<T>(slice: string, registry: Registry, register: () => T): T {
      const before = new Set(registry.definitionsInOrder());
      const current: ActiveRegistration = {
        shared: new Set(),
        protected: new Set(),
      };
      const previous = activeRegistration;
      activeRegistration = current;
      let registered: T;

      try {
        registered = registry[sliceScope](slice, register);
      } finally {
        activeRegistration = previous;
      }

      recordNewDefinitions(
        slice,
        registry,
        before,
        current,
        owners,
        commons,
        guardians,
      );
      return registered;
    },
    claimViews: (slice: string, prefixes: readonly string[]) =>
      claimSliceViews(slice, prefixes, views),
    ownership: Object.freeze({
      definitionOwner: (definition: Definition) => owners.get(definition),
      shared: (definition: Definition) => commons.has(definition),
      viewOwner: (view: string) => {
        for (const [prefix, owner] of views) {
          if (view.startsWith(prefix)) {
            return owner;
          }
        }

        return undefined;
      },
      structural: (relationship: Relationship) => engineOwned.has(relationship),
      carriers: () => [...owners],
      parentGuards: () => [...guardians],
    }),
  });
}
