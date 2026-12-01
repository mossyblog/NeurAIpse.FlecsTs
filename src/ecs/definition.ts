import type { z } from "zod";

export const childOfName = "ChildOf";
export const isAName = "IsA";
/** Logical marker for Flecs' builtin (Identifier, Name) pair. */
export const IdentifierName = Symbol("IdentifierName");

export type Tag = Readonly<{ kind: "tag"; name: string }>;
export type Relationship = Readonly<{ kind: "relationship"; name: string }>;
export type Component<T = unknown> = Readonly<{
  kind: "component";
  name: string;
  schema: z.ZodType<T>;
}>;
export type Definition = Tag | Relationship | Component;
