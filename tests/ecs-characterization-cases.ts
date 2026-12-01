import assert from "node:assert/strict";
import { test } from "node:test";
import {
  openFront,
  StoreGap,
  type CharStore,
  type FrontKind,
  type VariantKey,
} from "./ecs-characterization-fronts";
import "./ecs-characterization-mutations";
import "./ecs-characterization-lifecycle";
import { characterizationCases } from "./ecs-characterization-register";
export { characterizationCases } from "./ecs-characterization-register";
export type { CharCase } from "./ecs-characterization-register";
/* ---------------------------------------------------------------- runner */

/**
 * Register every case × front-end for one store with node:test.
 * `CHARACTERIZATION_VERIFY_TODO=1` turns todo variants into tests that must
 * still fail, so a todo that starts passing is reported.
 */
export function registerCharacterization(store: CharStore): void {
  const verifyTodo = process.env["CHARACTERIZATION_VERIFY_TODO"] === "1";
  const raw = process.env["CHARACTERIZATION_RAW"] === "1";
  const kinds: readonly FrontKind[] = ["transaction", "session"];

  for (const definition of characterizationCases) {
    for (const kind of kinds) {
      if (definition.only && !definition.only.includes(kind)) {
        continue;
      }

      const key: VariantKey = `${kind}/${store.kind}`;
      const missing = (definition.needs ?? []).filter(
        (capability) => !store.caps[capability],
      );
      const skip = raw ? undefined : definition.skip?.[key];
      // A store that lacks a needed capability must name a `skip` for the variant; it is never
      // a todo, because no migration step can give the in-memory store a connection pool.
      const todo = raw || skip ? undefined : definition.todo?.[key];
      const title = `${definition.id} [${key}]`;

      const body = async (): Promise<void> => {
        if (missing.length) {
          throw new StoreGap(missing.join(", "));
        }

        const session = await store.open();

        try {
          const front = await openFront(kind, session, definition.setup);
          await definition.run(front, store);
        } finally {
          await session.close();
        }
      };

      const mustStillFail = async (): Promise<void> => {
        const outcome = await body().then(
          () => "passed",
          () => "failed",
        );
        assert.equal(
          outcome,
          "failed",
          `case now passes on ${key}; remove its todo (${todo})`,
        );
      };

      /**
       * @intent Run the characterization case named in the title (its own header states the rule) through one front-end against one store.
       * @guards The case's own @guards line; todo variants document rules the current implementation does not meet yet, and skip variants name a store that cannot run the case while Postgres covers it.
       */
      void test(
        title,
        skip ? { skip } : todo && !verifyTodo ? { todo } : {},
        todo && verifyTodo ? mustStillFail : body,
      );
    }
  }
}
