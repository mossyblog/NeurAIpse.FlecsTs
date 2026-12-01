import { InvariantError } from "../ecs/errors";
import type { StorageTransaction } from "../ecs/storage";

/** Expire both storage methods and detached capability methods when work ends. */
export async function withMemoryScope<T>(
  tx: StorageTransaction,
  work: (scoped: StorageTransaction) => Promise<T>,
): Promise<T> {
  let active = true;
  const wrap = (target: object): object =>
    Object.fromEntries(
      Object.entries(target).map(([key, member]: [string, unknown]) => {
        if (typeof member === "function") {
          return [
            key,
            async function (this: unknown, ...args: unknown[]) {
              if (!active) {
                throw new InvariantError("transaction expired");
              }

              return Reflect.apply(member, this ?? target, args) as unknown;
            },
          ];
        }

        if (typeof member === "object" && member !== null) {
          const proto = Object.getPrototypeOf(member) as unknown;

          if (proto === Object.prototype || proto === null) {
            return [key, wrap(member)];
          }
        }

        return [key, member];
      }),
    );

  try {
    return await work(wrap(tx) as StorageTransaction);
  } finally {
    active = false;
  }
}
