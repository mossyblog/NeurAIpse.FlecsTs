import { z } from "zod";
import type { Component } from "../ecs/definition";
import { InvariantError } from "../ecs/errors";
import { shareDefinition } from "../ecs/guard-ownership";
import type { Registry } from "../ecs/registry";
import type { ApprovedComponent, VocabularyCatalog } from "../ecs/vocabulary";

/** Canonical approved definition for the shared optimistic revision `Version` component. */
export const versionApprovedComponent: ApprovedComponent = Object.freeze({
  schema: z.number().int().nonnegative(),
  units: "revision number",
  description: "Revision number for an optimistic update",
  contexts: Object.freeze([
    "Access policy configuration",
    "Document revision edit",
  ] as const),
});

const versions = new WeakMap<Registry, Component<number>>();

/** Share the same optimistic version vocabulary across feature slices. */
export function versionComponent(registry: Registry): Component<number> {
  let version = versions.get(registry);

  if (!version) {
    // Several slices use it, so none owns it: the entity it is written on decides.
    version = shareDefinition(
      registry.component(
        "Version",
        versionApprovedComponent.schema as z.ZodType<number>,
        {
          description: versionApprovedComponent.description,
          secondUse: versionApprovedComponent.contexts[1],
          units: versionApprovedComponent.units,
          contexts: versionApprovedComponent.contexts,
        },
      ),
    );
    versions.set(registry, version);
  }

  return version;
}

/**
 * Extend a base `VocabularyCatalog` with domain-specific approved components, rejecting
 * duplicate component keys so a domain cannot silently overwrite a platform component.
 */
export function extendVocabulary<
  TBase extends VocabularyCatalog,
  TExtra extends Readonly<Record<string, ApprovedComponent>>,
>(
  base: TBase,
  extra: TExtra,
): Readonly<{
  version: TBase["version"];
  components: Readonly<TBase["components"] & TExtra>;
}> {
  for (const name of Object.keys(extra)) {
    if (Object.hasOwn(base.components, name)) {
      throw new InvariantError(`vocabulary already defines component ${name}`);
    }
  }

  return Object.freeze({
    version: base.version,
    components: Object.freeze({ ...base.components, ...extra }),
  });
}
