/**
 * Slices for the guard-ownership suites (ecs-core.md D12), shared by the in-memory and Postgres runs.
 *
 * Four modules with deliberately different guards, so that who was consulted tells the whole story:
 * - `bravo` owns a tag, a component, a shared component and a view prefix; it refuses `actors.outsider`.
 * - `alpha` owns a tag, a component and a view prefix; it grants everyone but `actors.bravoOnly`.
 * - `mute` owns a tag and has no guard at all.
 * - `gate` owns nothing and grants `create` and nothing else.
 * Every guard appends `<slice>:<mutation type>` to the spy, so a test can assert which guards ran.
 */
import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { defineSlice } from "../src";
import type { Registry, Session, SliceContext, SliceDefinitions } from "../src";
import { protectChildren, shareDefinition } from "../src/ecs/guard-ownership";

/** Three actors told apart by which slice refuses them. */
export const actors = Object.freeze({
  /** alpha grants, bravo refuses. */
  outsider: randomUUID(),
  /** bravo grants, alpha refuses. */
  bravoOnly: randomUUID(),
  /** Everyone grants. */
  trusted: randomUUID(),
});

export const permission = "ownership.write";
export const feature = "ownership.enabled";
/** Every fixture slice runs its commands under `permission`, so each declares it (the catalogue accepts a repeat with the same label). */
export const declared = [
  { action: permission, label: "Write ownership fixtures" },
];

/** Guard consultations, as `<slice>:<mutation type>`, in the order they happened. */
export type Spy = string[];

/** The only API each fixture slice has: run a command that stages whatever the test writes. */
export type Runner = Readonly<{
  run(
    context: VerifiedTenantContext,
    work: (session: Session) => Promise<string>,
  ): Promise<string>;
}>;

export function runner<TDefs>(ctx: SliceContext<TDefs>): Runner {
  return Object.freeze({
    run: (context, work) =>
      ctx.command(
        context,
        {
          permission,
          feature,
          command: `ownership.${ctx.name}`,
          key: randomUUID(),
          input: null,
          allowDestructedResult: true,
          checkInput: async () => true,
          checkResult: async () => true,
        },
        work,
      ),
  });
}

const meaning = (what: string) => ({
  description: `${what} of a record`,
  secondUse: `${what} of another record`,
});

export function bravoSlice(spy: Spy) {
  return defineSlice({
    name: "bravo",
    permissions: declared,
    views: ["bravo:"],
    definitions: (registry: Registry) => ({
      mark: registry.tag("Bravo"),
      secret: registry.component("Secret", z.string(), meaning("Secret")),
      // Used by more than one slice, so bravo shares it instead of owning it.
      stamp: shareDefinition(
        registry.component("Stamp", z.number(), meaning("Stamp")),
      ),
    }),
    guards: () => [
      ({ context, mutation }) => {
        spy.push(`bravo:${mutation.type}`);
        return context.actorId !== actors.outsider;
      },
    ],
    setup: runner,
  });
}

export type BravoDefinitions = ReturnType<
  ReturnType<typeof bravoSlice>["definitions"]
>;

export function alphaSlice(
  spy: Spy,
  options: Readonly<{ shareForeign?: boolean; protectForeign?: boolean }> = {},
) {
  return defineSlice({
    name: "alpha",
    permissions: declared,
    requires: ["bravo"],
    views: ["alpha:"],
    definitions: (registry: Registry, required: SliceDefinitions) => {
      if (options.shareForeign) {
        // Not alpha's to share: it did not register it.
        shareDefinition((required.bravo as BravoDefinitions).secret);
      }

      if (options.protectForeign) {
        // Not alpha's to protect either: bravo registered it.
        protectChildren((required.bravo as BravoDefinitions).mark);
      }

      return {
        mark: registry.tag("Alpha"),
        label: registry.component("Label", z.string(), meaning("Label")),
      };
    },
    guards: () => [
      ({ context, mutation }) => {
        spy.push(`alpha:${mutation.type}`);
        return context.actorId !== actors.bravoOnly;
      },
    ],
    setup: runner,
  });
}

export type AlphaDefinitions = ReturnType<
  ReturnType<typeof alphaSlice>["definitions"]
>;

/** A module with definitions and no guard: nobody can write it. */
export function muteSlice() {
  return defineSlice({
    name: "mute",
    permissions: declared,
    definitions: (registry: Registry) => ({ mark: registry.tag("Mute") }),
    setup: runner,
  });
}

export type MuteDefinitions = ReturnType<
  ReturnType<typeof muteSlice>["definitions"]
>;

/** A module that owns nothing and grants `create` only. */
export function gateSlice(spy: Spy) {
  return defineSlice({
    name: "gate",
    permissions: declared,
    definitions: () => ({}),
    guards: () => [
      ({ mutation }) => {
        spy.push(`gate:${mutation.type}`);
        return mutation.type === "create";
      },
    ],
    setup: runner,
  });
}

/** A module that owns one tag and grants everything: the permissive issuer whose commands must still defer to the owners of what they touch. */
export function permissiveSlice(spy: Spy) {
  return defineSlice({
    name: "permissive",
    permissions: declared,
    definitions: (registry: Registry) => ({ mark: registry.tag("Permissive") }),
    guards: () => [
      ({ mutation }) => {
        spy.push(`permissive:${mutation.type}`);
        return true;
      },
    ],
    setup: runner,
  });
}

export type PermissiveDefinitions = ReturnType<
  ReturnType<typeof permissiveSlice>["definitions"]
>;

/**
 * A module that owns a container tag and protects its children (`protectChildren`): it grants everything except to
 * `actors.outsider`, so a refusal that comes from it is told apart from one that does not ask it at all.
 */
export function vaultSlice(spy: Spy) {
  return defineSlice({
    name: "vault",
    permissions: declared,
    definitions: (registry: Registry) => ({
      mark: protectChildren(registry.tag("Vault")),
    }),
    guards: () => [
      ({ context, mutation }) => {
        spy.push(`vault:${mutation.type}`);
        return context.actorId !== actors.outsider;
      },
    ],
    setup: runner,
  });
}

export type VaultDefinitions = ReturnType<
  ReturnType<typeof vaultSlice>["definitions"]
>;
