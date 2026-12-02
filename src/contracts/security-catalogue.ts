import { z } from "zod";
import { managedAccessMarker } from "./context";

/**
 * A permission action: dotted lowercase words (`documents.read`), never the managed-access marker.
 * Hyphenated keys do not satisfy it. The one definition: the catalogue, role plans and routes share it.
 */
export const actionSchema = z
  .string()
  .regex(/^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$/)
  .refine((permission) => permission !== managedAccessMarker);

export type Action = z.infer<typeof actionSchema>;

/** Standardized capability verb attached to a permission declaration. */
export const permissionVerbSchema = z.enum([
  "view",
  "create",
  "edit",
  "delete",
  "approve",
  "export",
  "import",
  "configure",
]);

export type PermissionVerb = z.infer<typeof permissionVerbSchema>;

/** Dotted lowercase key of a feature flag (`documents.enabled`); the same shape an action has. */
const featureKeySchema = z
  .string()
  .regex(/^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$/);

const catalogueSegmentSchema = z.string().trim().min(1).max(120);

const systemBootstrapAction = "security.bootstrap";

/**
 * What a slice declares for one action it uses (docs/specs/security-module.md section 5.3).
 * `label` is the display text stored on the tenant's `Permission` entity; `feature` names the flag
 * that must be on for the action to matter.
 */
export const permissionDeclarationSchema = z
  .object({
    action: actionSchema,
    label: z.string().trim().min(1).max(200),
    description: z.string().trim().min(1).max(1000).optional(),
    feature: featureKeySchema.optional(),
    area: catalogueSegmentSchema.optional(),
    module: catalogueSegmentSchema.optional(),
    resource: catalogueSegmentSchema.optional(),
    verb: permissionVerbSchema.optional(),
  })
  .strict();

/** One declared action of a slice's catalogue entry. */
export type PermissionDeclaration = z.infer<typeof permissionDeclarationSchema>;

/** A declared action with the slice that declared it first. */
export type PermissionCatalogueEntry = Readonly<
  PermissionDeclaration & { slice: string }
>;

/**
 * Every action the registered slices declared, sealed with the engine. A slice cannot use an action
 * that is not in it (`ctx.command`, `ctx.read` and `ctx.stream` throw), so the catalogue cannot drift
 * from the code. Entries keep slice registration order, then declaration order.
 */
export type PermissionCatalogue = Readonly<{
  entries: readonly PermissionCatalogueEntry[];
  has(action: string): boolean;
  get(action: string): PermissionCatalogueEntry | undefined;
}>;

/** Scope selector for an ordered access rule, from all permissions down to one concrete action. */
export const accessRuleScopeSchema = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("all") }).strict(),
  z.object({ kind: z.literal("area"), area: catalogueSegmentSchema }).strict(),
  z
    .object({
      kind: z.literal("module"),
      area: catalogueSegmentSchema,
      module: catalogueSegmentSchema,
    })
    .strict(),
  z
    .object({
      kind: z.literal("resource"),
      area: catalogueSegmentSchema,
      module: catalogueSegmentSchema,
      resource: catalogueSegmentSchema,
    })
    .strict(),
  z.object({ kind: z.literal("action"), action: actionSchema }).strict(),
]);

export type AccessRuleScope = z.infer<typeof accessRuleScopeSchema>;

function matchesScope(
  entry: PermissionDeclaration,
  scope: AccessRuleScope,
): boolean {
  switch (scope.kind) {
    case "all":
      return true;
    case "area":
      return entry.area === scope.area;
    case "module":
      return entry.area === scope.area && entry.module === scope.module;
    case "resource":
      return (
        entry.area === scope.area &&
        entry.module === scope.module &&
        entry.resource === scope.resource
      );
    case "action":
      return entry.action === scope.action;
  }
}

/**
 * Resolve one or more access-rule scopes and an optional verb filter against a permission catalogue.
 * Always excludes `security.bootstrap` and any caller-supplied `excludeActions`, preserving catalogue order.
 */
export function matchingCatalogueActions(
  catalogue: PermissionCatalogue | readonly PermissionDeclaration[],
  scopes: AccessRuleScope | readonly AccessRuleScope[],
  verbs?: readonly PermissionVerb[],
  excludeActions?: Iterable<string>,
): Action[] {
  const entries = Array.isArray(catalogue)
    ? catalogue
    : (catalogue as PermissionCatalogue).entries;
  const scopeList = Array.isArray(scopes)
    ? scopes
    : [scopes as AccessRuleScope];

  if (!scopeList.length) {
    return [];
  }

  const excluded = new Set<string>([
    systemBootstrapAction,
    ...(excludeActions ?? []),
  ]);
  const verbSet = verbs && verbs.length > 0 ? new Set(verbs) : undefined;
  const seen = new Set<string>();
  const matched: Action[] = [];

  for (const entry of entries) {
    if (excluded.has(entry.action) || seen.has(entry.action)) {
      continue;
    }

    if (verbSet && (entry.verb === undefined || !verbSet.has(entry.verb))) {
      continue;
    }

    if (scopeList.some((scope) => matchesScope(entry, scope))) {
      seen.add(entry.action);
      matched.push(entry.action);
    }
  }

  return matched;
}
