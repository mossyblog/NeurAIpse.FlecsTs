import type { Pool, PoolClient } from "pg";

export type Statement = Readonly<{
  text: string;
  parameters: readonly unknown[];
}>;

/**
 * Record every statement a pool's clients send, at the real driver boundary,
 * so plan tests can EXPLAIN what the adapter actually ran.
 * @param pool - Real runtime pool to observe.
 * @param statements - Array the recorded statements are appended to.
 * @returns A pool whose clients record before delegating.
 */
export function recordStatements(pool: Pool, statements: Statement[]): Pool {
  return new Proxy(pool, {
    get(target, key, receiver) {
      if (key !== "connect") {
        return Reflect.get(target, key, receiver) as unknown;
      }

      return async () => {
        const client = await target.connect();
        return new Proxy(client, {
          get(connection, method, clientReceiver) {
            if (method !== "query") {
              return Reflect.get(connection, method, clientReceiver) as unknown;
            }

            return (text: string, parameters: readonly unknown[] = []) => {
              statements.push({
                text: text.replace(/\s+/g, " ").trim(),
                parameters: structuredClone(parameters),
              });
              return connection.query(text, [...parameters]);
            };
          },
        }) satisfies PoolClient;
      };
    },
  });
}
