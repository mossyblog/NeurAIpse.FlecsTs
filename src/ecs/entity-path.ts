import type { Entity } from "./entity";
import { ValidationError } from "./errors";
import { validEntityName } from "./shared";

/** Escape a name for a path: backslashes first, then the separator. */
export function escapeSegment(name: string, separator: string): string {
  return name
    .replaceAll("\\", () => "\\\\")
    .replaceAll(separator, () => `\\${separator}`);
}

export type PathFormat = { separator?: string; prefix?: string };
export type LookupFormat = PathFormat & { recursive?: boolean };
export type PathOptions = PathFormat & { relativeTo?: Entity };

export function assertPathFormat(separator: string, prefix?: string): void {
  if (!separator || separator.includes("\0") || prefix?.includes("\0")) {
    throw new ValidationError("invalid path formatting");
  }
}

/** Parse the configured path separator, escaped literals, and root prefix. */
export function parsePath(
  path: string,
  { separator = "::", prefix = "::" }: PathFormat = {},
) {
  assertPathFormat(separator, prefix);

  const absolute = prefix.length > 0 && path.startsWith(prefix);
  const source = absolute ? path.slice(prefix.length) : path;
  const parts: string[] = [];
  let part = "";

  for (let index = 0; index < source.length; ) {
    if (source.startsWith("\\\\", index)) {
      part += "\\";
      index += 2;
    } else if (source.startsWith(`\\${separator}`, index)) {
      part += separator;
      index += separator.length + 1;
    } else if (source.startsWith(separator, index)) {
      parts.push(part);
      part = "";
      index += separator.length;
    } else {
      part += source.charAt(index++);
    }
  }

  parts.push(part);

  // One name rule everywhere: an escaped separator may be a literal, but the
  // resulting name must still satisfy setName (e.g. never contain "::").
  if (!parts.every((part) => validEntityName(part))) {
    throw new ValidationError("invalid entity path");
  }

  return { absolute, parts };
}
