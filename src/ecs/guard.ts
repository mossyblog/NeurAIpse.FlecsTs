import type { Definition } from "./definition";
import type { Guard, Mutation } from "./mutation";
import { InvariantError } from "./errors";

export type GuardScope = Readonly<{
  mutations?: readonly Mutation["type"][];
  definitions?: readonly Definition[];
}>;

/** Define a named guard over selected mutation kinds and registered definitions. */
export function guard(name: string, scope: GuardScope, check: Guard): Guard {
  if (!name.trim()) {
    throw new InvariantError("guard name is required");
  }

  const mutations = scope.mutations ? new Set(scope.mutations) : undefined;
  const definitions = scope.definitions
    ? new Set(scope.definitions)
    : undefined;

  return async (context, mutation, tx) => {
    if (mutations && !mutations.has(mutation.type)) {
      return;
    }

    if (definitions) {
      const id =
        "component" in mutation
          ? mutation.component
          : "tag" in mutation
            ? mutation.tag
            : "relationship" in mutation
              ? mutation.relationship
              : undefined;

      if (!id || !definitions.has(id)) {
        return;
      }
    }

    await check(context, mutation, tx);
  };
}
