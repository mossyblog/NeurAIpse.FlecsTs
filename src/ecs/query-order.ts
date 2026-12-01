import { z } from "zod";
import { entityIdSchema } from "../contracts/context";
import { AccessError, ValidationError } from "./errors";
import type { StorageQueryCursor } from "./query-storage";

const pathSegmentPattern = /^[A-Za-z0-9_]+$/;
const wrapperSchemaTypes = new Set([
  "optional",
  "nullable",
  "default",
  "prefault",
  "readonly",
  "catch",
  "nonoptional",
]);

const numericCursorValuePattern =
  /^-?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?$/;

export const cursorSchema = z
  .object({
    id: entityIdSchema,
    ordinal: z
      .string()
      .regex(/^-?\d+$/)
      .nullable(),
    sortValue: z.union([z.string(), z.number().finite(), z.null()]).optional(),
    wildcardTargets: z.array(entityIdSchema.nullable()).optional(),
  })
  .strict();

export function assertNumericCursorSortValue(
  sortValue: StorageQueryCursor["sortValue"],
): void {
  if (sortValue === undefined || sortValue === null) {
    return;
  }

  if (typeof sortValue === "number") {
    if (!Number.isFinite(sortValue)) {
      throw new AccessError("validation_failed", "invalid query cursor");
    }

    return;
  }

  if (!numericCursorValuePattern.test(sortValue)) {
    throw new AccessError("validation_failed", "invalid query cursor");
  }
}

function unwrapOrderSchema(schema: unknown): unknown {
  let current = schema;

  while (current && typeof current === "object") {
    const def = (current as { _zod?: { def?: Record<string, unknown> } })._zod
      ?.def;

    if (!def || !wrapperSchemaTypes.has(String(def.type))) {
      return current;
    }

    current = def.innerType;
  }

  return current;
}

export function inferOrderValueType(
  schema: unknown,
  path?: readonly string[],
): "number" | "text" {
  let current = unwrapOrderSchema(schema);

  for (const segment of path ?? []) {
    const def = (
      current as { _zod?: { def?: Record<string, unknown> } } | undefined
    )?._zod?.def;
    const shape = (current as { shape?: Record<string, unknown> } | undefined)
      ?.shape;

    if (def?.type === "object" && shape) {
      if (!(segment in shape)) {
        throw new ValidationError(`unknown orderBy path segment: ${segment}`);
      }

      current = unwrapOrderSchema(shape[segment]);
      continue;
    }

    if (def?.type === "record" && def.valueType !== undefined) {
      current = unwrapOrderSchema(def.valueType);
      continue;
    }

    return "text";
  }

  const type = String(
    (current as { _zod?: { def?: { type?: unknown } } } | undefined)?._zod?.def
      ?.type ?? "",
  );
  return type === "number" || type === "int" || type === "bigint"
    ? "number"
    : "text";
}

export function validatePath(
  path: readonly string[] | undefined,
): readonly string[] | undefined {
  if (path === undefined) {
    return undefined;
  }

  if (!Array.isArray(path) || !path.length) {
    throw new ValidationError("query path must be a non-empty array");
  }

  for (const segment of path) {
    if (typeof segment !== "string" || !pathSegmentPattern.test(segment)) {
      throw new ValidationError("invalid query path segment");
    }
  }

  return Object.freeze([...path]);
}
