import { z } from "zod";
import { ValidationError } from "./errors";

const externalIdSchemas = new WeakSet<object>();

const wrapperSchemaTypes = new Set([
  "optional",
  "nullable",
  "default",
  "prefault",
  "readonly",
  "catch",
  "nonoptional",
]);

const referenceNames = new Set([
  "id",
  "ids",
  "ref",
  "refs",
  "uuid",
  "guid",
  "fk",
  "parent",
  "entity",
  "owner",
  "owners",
]);

const stateFlags = new Set([
  "active",
  "primary",
  "default",
  "enabled",
  "disabled",
  "required",
  "optional",
  "visible",
  "hidden",
  "public",
  "private",
  "archived",
  "deleted",
  "current",
  "final",
  "locked",
  "open",
  "closed",
  "valid",
  "verified",
  "approved",
  "paid",
  "billable",
  "taxable",
  "exempt",
  "recurring",
]);

/**
 * Mark a string schema as an external third-party identifier (such as a Stripe
 * customer ID or external correlation UUID) rather than an internal ECS reference.
 * @param schema - Underlying Zod string schema; defaults to a non-empty string.
 * @returns A marked schema instance exempted from ECS reference-key and UUID bans.
 */
export function externalId<T extends z.ZodType<string> = z.ZodString>(
  schema?: T,
): T {
  const marked = schema
    ? (schema as z.ZodType<string>).refine(() => true)
    : z.string().min(1);
  externalIdSchemas.add(marked);
  return marked as unknown as T;
}

function unwrapSchema(schema: unknown): unknown {
  let current = schema;

  while (current && typeof current === "object") {
    if (externalIdSchemas.has(current)) {
      return current;
    }

    const def = (current as { _zod?: { def?: Record<string, unknown> } })._zod
      ?.def;

    if (!def || !wrapperSchemaTypes.has(String(def.type))) {
      return current;
    }

    current = def.innerType;
  }

  return current;
}

function isExternalSchema(schema: unknown): boolean {
  const unwrapped = unwrapSchema(schema);
  return Boolean(
    unwrapped &&
      typeof unwrapped === "object" &&
      externalIdSchemas.has(unwrapped),
  );
}

function resolveChildEntry(
  schema: unknown,
  key: string,
): { childSchema: unknown; keyExternal: boolean } {
  const unwrapped = unwrapSchema(schema);

  if (!unwrapped || typeof unwrapped !== "object") {
    return { childSchema: undefined, keyExternal: false };
  }

  const def = (unwrapped as { _zod?: { def?: Record<string, unknown> } })._zod
    ?.def;

  if (!def) {
    return { childSchema: undefined, keyExternal: false };
  }

  if (def.type === "object") {
    const shape = (unwrapped as { shape?: Record<string, unknown> }).shape;
    const childSchema =
      shape && Object.prototype.hasOwnProperty.call(shape, key)
        ? shape[key]
        : undefined;
    return { childSchema, keyExternal: isExternalSchema(childSchema) };
  }

  if (def.type === "record") {
    return {
      childSchema: def.valueType,
      keyExternal: isExternalSchema(def.keyType),
    };
  }

  if (
    (def.type === "union" || def.type === "discriminatedUnion") &&
    Array.isArray(def.options)
  ) {
    for (const option of def.options) {
      if (!option || typeof option !== "object") {
        continue;
      }

      const candidate = resolveChildEntry(option, key);

      if (candidate.childSchema !== undefined || candidate.keyExternal) {
        return candidate;
      }
    }
  }

  return { childSchema: undefined, keyExternal: false };
}

function resolveArrayItemSchema(
  schema: unknown,
  index: number,
  itemValue: unknown,
): unknown {
  const unwrapped = unwrapSchema(schema);

  if (!unwrapped || typeof unwrapped !== "object") {
    return undefined;
  }

  const def = (unwrapped as { _zod?: { def?: Record<string, unknown> } })._zod
    ?.def;

  if (!def) {
    return undefined;
  }

  if (def.type === "array") {
    return def.element;
  }

  if (def.type === "tuple") {
    const items = Array.isArray(def.items) ? def.items : [];
    return items[index] ?? def.rest;
  }

  if (
    (def.type === "union" || def.type === "discriminatedUnion") &&
    Array.isArray(def.options)
  ) {
    return def.options.find(
      (option) =>
        option &&
        typeof option === "object" &&
        "safeParse" in option &&
        typeof (option as { safeParse: unknown }).safeParse === "function" &&
        (option as z.ZodTypeAny).safeParse(itemValue).success,
    );
  }

  return undefined;
}

function resolveValueSchema(schema: unknown, value: unknown): unknown {
  const unwrapped = unwrapSchema(schema);

  if (!unwrapped || typeof unwrapped !== "object") {
    return unwrapped;
  }

  const def = (unwrapped as { _zod?: { def?: Record<string, unknown> } })._zod
    ?.def;

  if (
    def &&
    (def.type === "union" || def.type === "discriminatedUnion") &&
    Array.isArray(def.options)
  ) {
    for (const option of def.options) {
      if (
        option &&
        typeof option === "object" &&
        "safeParse" in option &&
        typeof (option as { safeParse: unknown }).safeParse === "function" &&
        (option as z.ZodTypeAny).safeParse(value).success
      ) {
        return unwrapSchema(option);
      }
    }
  }

  return unwrapped;
}

/**
 * Whether a key's final word names a reference, across camelCase and delimiters.
 * @param key - Object key to inspect.
 * @param booleanValued - Whether the property value is a boolean.
 */
function referenceKey(key: string, booleanValued: boolean): boolean {
  const segments = key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .split(/[-_.\s]+/)
    .filter(Boolean)
    .map((segment) => segment.toLowerCase());
  const last = segments.at(-1);

  if (
    (last !== undefined && referenceNames.has(last)) ||
    segments.includes("foreign")
  ) {
    return true;
  }

  return (
    booleanValued &&
    segments[0] === "is" &&
    segments.length > 1 &&
    !stateFlags.has(segments.slice(1).join(""))
  );
}

function visitPlainObject(
  value: object,
  seen: Set<object>,
  top: boolean,
  resolvedSchema: unknown,
): void {
  if (Object.getPrototypeOf(value) !== Object.prototype) {
    throw new ValidationError("invalid value");
  }

  const entries = Object.entries(value);

  if (top && !entries.length) {
    throw new ValidationError("empty component");
  }

  for (const [key, item] of entries) {
    const { childSchema, keyExternal } = resolveChildEntry(resolvedSchema, key);

    if (
      !keyExternal &&
      (z.string().uuid().safeParse(key).success ||
        referenceKey(key, typeof item === "boolean"))
    ) {
      throw new ValidationError("reference or classification field");
    }

    visitValue(item, seen, false, childSchema);
  }
}

function visitValue(
  v: unknown,
  seen: Set<object>,
  top: boolean,
  currentSchema?: unknown,
): void {
  const resolvedSchema = resolveValueSchema(currentSchema, v);
  const external = isExternalSchema(resolvedSchema);

  if (top && (v === null || typeof v === "boolean")) {
    throw new ValidationError("tag-like component value");
  }

  if (
    v === null ||
    typeof v === "boolean" ||
    (typeof v === "number" && Number.isFinite(v))
  ) {
    return;
  }

  if (typeof v === "string") {
    if (!external && z.string().uuid().safeParse(v).success) {
      throw new ValidationError("references are not values");
    }

    return;
  }

  if (typeof v !== "object" || seen.has(v)) {
    throw new ValidationError("invalid value");
  }

  seen.add(v);

  if (Array.isArray(v)) {
    v.forEach((item, index) => {
      visitValue(
        item,
        seen,
        false,
        resolveArrayItemSchema(resolvedSchema, index, item),
      );
    });
  } else {
    visitPlainObject(v, seen, top, resolvedSchema);
  }

  seen.delete(v);
}

/**
 * Require JSON values without unmarked reference-shaped keys or UUIDs at any depth.
 * Schemas marked via `externalId()` permit third-party IDs and UUIDs at their slot.
 */
export function assertValue(value: unknown, schema?: z.ZodType): void {
  visitValue(value, new Set(), true, schema);
}
