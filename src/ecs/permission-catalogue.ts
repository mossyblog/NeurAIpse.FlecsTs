import { permissionDeclarationSchema } from "../contracts/security-catalogue";
import type {
  PermissionCatalogue,
  PermissionCatalogueEntry,
  PermissionDeclaration,
} from "../contracts/security-catalogue";
import { InvariantError } from "./errors";
import type { HttpSliceRoute } from "./http-route";

/** One slice's declarations, in the order the slice listed them. */
export type SliceDeclarations = Readonly<{
  slice: string;
  declarations: readonly PermissionDeclaration[];
}>;

/**
 * Seal the catalogue of every slice's declared actions.
 * An action declared by two slices keeps the first declaration; a second one must repeat its label.
 * @param declared - Each slice's declarations, in slice registration order.
 * @returns The catalogue.
 * @throws InvariantError for a malformed declaration, a managed marker, or one action under two labels.
 */
export function buildPermissionCatalogue(
  declared: readonly SliceDeclarations[],
): PermissionCatalogue {
  const byAction = new Map<string, PermissionCatalogueEntry>();

  for (const { slice, declarations } of declared) {
    for (const raw of declarations) {
      const parsed = permissionDeclarationSchema.safeParse(raw);

      if (!parsed.success) {
        throw new InvariantError(
          `slice ${slice} declares an invalid permission: ${JSON.stringify((raw as { action?: unknown } | null)?.action)}`,
        );
      }

      const existing = byAction.get(parsed.data.action);

      if (!existing) {
        byAction.set(
          parsed.data.action,
          Object.freeze({ ...parsed.data, slice }),
        );
      } else if (existing.label !== parsed.data.label) {
        throw new InvariantError(
          `permission ${parsed.data.action} is declared by ${existing.slice} and ${slice} with different labels`,
        );
      }
    }
  }

  const entries = Object.freeze([...byAction.values()]);
  return Object.freeze({
    entries,
    has: (action: string) => byAction.has(action),
    get: (action: string) => byAction.get(action),
  });
}

/**
 * Refuse a permission no slice declared, in every environment: a module cannot use what it did not declare.
 * The message is for the developer; the HTTP layer answers an `InvariantError` with a bare 500.
 * @param catalogue - The sealed catalogue.
 * @param permission - The permission a command, read or stream names.
 * @throws InvariantError when it is not declared.
 */
export function assertDeclaredPermission(
  catalogue: PermissionCatalogue,
  permission: string,
): void {
  if (!catalogue.has(permission)) {
    throw new InvariantError(`undeclared permission: ${permission}`);
  }
}

/**
 * Refuse a route whose contract names a permission no slice declared. Part of sealing.
 * @param catalogue - The sealed catalogue.
 * @param routes - Every route the slices declared.
 * @throws InvariantError naming the first such route.
 */
export function assertRoutePermissionsDeclared(
  catalogue: PermissionCatalogue,
  routes: readonly HttpSliceRoute[],
): void {
  for (const { contract } of routes) {
    if (
      contract.permission !== undefined &&
      !catalogue.has(contract.permission)
    ) {
      throw new InvariantError(
        `route ${contract.name} requires undeclared permission: ${contract.permission}`,
      );
    }
  }
}
