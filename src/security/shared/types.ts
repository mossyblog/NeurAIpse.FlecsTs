import type {
  Mutation,
  PermissionCatalogue,
  ReadSession,
  SliceContext,
} from "../../index";
import type { SecurityDefinitions } from "../data";

/** What the administration needs of its slice: the definitions and the authorized command and read entry points. */
export type SecurityContext = Pick<
  SliceContext<SecurityDefinitions>,
  "definitions" | "command" | "read" | "catalogue"
> &
  /** Platform-only capabilities on the security slice's own context (`subjects.ts`, `me.ts`). */
  Partial<
    Pick<SliceContext<SecurityDefinitions>, "membershipAdmin" | "memberRead">
  >;

/** What the lifecycle clauses see of a command: the guard's own view and the actor. */
export type SecurityGuardInput = Readonly<{
  read: ReadSession;
  created(entity: string): boolean;
  catalogue: PermissionCatalogue;
  actor: string;
}>;

/** Minimal guard view needed for self-elevation predicates. */
export type ElevationInput = Pick<SecurityGuardInput, "read" | "actor">;

/** What an actor may do with access: whether it is a Superuser, and the actions it may hand out (its ceiling). */
export type Authority = Readonly<{
  superuser: boolean;
  ceiling: ReadonlySet<string>;
}>;

export type Tagging = Extract<Mutation, { type: "addTag" | "removeTag" }>;
export type Linking = Extract<Mutation, { type: "addEdge" | "removeEdge" }>;
export type Setting = Extract<Mutation, { type: "setComponent" }>;
export type Unpairing = Extract<Mutation, { type: "removePair" }>;

/** The three access relationships a Subject can hold: role assignments, direct holds, and delegation ceilings. */
export function accessRelationships(definitions: SecurityDefinitions) {
  return [
    definitions.receives,
    definitions.holds,
    definitions.delegates,
  ] as const;
}
