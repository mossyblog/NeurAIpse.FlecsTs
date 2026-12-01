import { InvariantError } from "./errors";

/** Definitions of other slices, keyed by slice name. */
type DefinitionsBySlice = Readonly<Record<string, unknown>>;

/** Keys a runtime probes any value with (`await`, `JSON.stringify`): they are not a slice name, so they read as absent. */
const protocolKeys = new Set<PropertyKey>(["then", "toJSON"]);

function isPlain(value: object): boolean {
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * Freeze a slice's definitions where they stand: plain objects and arrays, all the way down. A registered definition
 * is already frozen and so is left as it is; a class instance, `Map` or function is not a plain value and is not reached.
 * @param value - What `definitions` returned.
 * @returns The same value, frozen.
 */
export function deepFreeze<T>(value: T): T {
  if (
    typeof value === "object" &&
    value !== null &&
    !Object.isFrozen(value) &&
    (Array.isArray(value) || isPlain(value))
  ) {
    Object.freeze(value);

    for (const member of Object.values(value)) {
      deepFreeze(member);
    }
  }

  return value;
}

/**
 * The definitions of exactly the slices a slice declared, as a frozen map. Reading the definitions of any
 * other slice (a registered one it did not require, or one that is not registered) throws `InvariantError`;
 * writing to the map throws `TypeError`. A declared slice that is not registered reads as `undefined`.
 * @param slice - The slice reading, named in the refusal.
 * @param declared - The slice names it may read.
 * @param registered - Definitions of every slice registered so far; each entry is frozen where it stands.
 * @returns The map the slice receives as `required`.
 */
export function requiredDefinitions(
  slice: string,
  declared: readonly string[],
  registered: DefinitionsBySlice,
): DefinitionsBySlice {
  const allowed = new Set(declared);
  const visible = Object.create(null) as Record<string, unknown>;

  for (const name of allowed) {
    if (name in registered) {
      visible[name] = deepFreeze(registered[name]);
    }
  }

  Object.freeze(visible);

  const refuse = (key: string): never => {
    throw new InvariantError(
      `slice ${slice} read the definitions of ${key}, which it does not require`,
    );
  };

  return new Proxy(visible, {
    get(target, key, receiver) {
      if (
        typeof key === "string" &&
        !allowed.has(key) &&
        !protocolKeys.has(key)
      ) {
        return refuse(key);
      }

      return Reflect.get(target, key, receiver) as unknown;
    },
    has(target, key) {
      if (typeof key === "string" && !allowed.has(key)) {
        return refuse(key);
      }

      return Reflect.has(target, key);
    },
  });
}
