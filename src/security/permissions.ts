import type { PermissionDeclaration } from "../index";

/** Feature flag gating all security administration commands and queries. */
export const securityFeature = "security.enabled";

/**
 * The one-shot seed capability (spec 5.3, 5.4). It is declared so the catalogue is complete, but it is conferred
 * only by the admin-written `{security.bootstrap}` membership row: the managed resolver never grants it, not even
 * to a Superuser, and no ceiling contains it (D-51), so no role, hold or delegation can hand it out.
 */
export const bootstrapAction = "security.bootstrap";

/** The Superuser-only repair of the four container path segments (D-67). */
export const repairAction = "security.containers.repair";

export const securityPreview = "security.preview";
export const securityConfigure = "security.configure";
export const securitySuspend = "security.suspend";
export const securityUsersSave = "security.users.save";
export const securityUsersDelete = "security.users.delete";
export const securityUsersAssign = "security.users.assign";
export const securityDelegationSave = "security.delegation.save";

/** The actions the security slice uses (docs/specs/security-module.md section 5.3). */
export const securityPermissions: readonly PermissionDeclaration[] = [
  {
    action: securityPreview,
    label: "Inspect security",
    description:
      "Explain, preview and query subjects, roles, cohorts, the catalogue and who holds an action.",
    feature: securityFeature,
    area: "admin",
    module: "security",
    resource: "access",
    verb: "view",
  },
  {
    action: securityConfigure,
    label: "Configure roles and cohorts",
    description: "Register and save roles and cohorts.",
    feature: securityFeature,
    area: "admin",
    module: "security",
    resource: "policy",
    verb: "configure",
  },
  {
    action: securitySuspend,
    label: "Suspend subjects",
    description: "Suspend a subject or lift its suspension.",
    feature: securityFeature,
    area: "admin",
    module: "security",
    resource: "subject",
    verb: "edit",
  },
  {
    action: securityUsersSave,
    label: "Save users",
    description: "Provision a subject and its membership. Superuser only.",
    feature: securityFeature,
    area: "admin",
    module: "security",
    resource: "subject",
    verb: "create",
  },
  {
    action: securityUsersDelete,
    label: "Offboard users",
    description:
      "Offboard a subject and remove its membership. Superuser only.",
    feature: securityFeature,
    area: "admin",
    module: "security",
    resource: "subject",
    verb: "delete",
  },
  {
    action: securityUsersAssign,
    label: "Assign roles and direct grants",
    description:
      "Assign a role or a direct grant to a subject, within the assigner's own ceiling.",
    feature: securityFeature,
    area: "admin",
    module: "security",
    resource: "assignment",
    verb: "edit",
  },
  {
    action: securityDelegationSave,
    label: "Save delegation ceilings",
    description:
      "Change what a subject may hand out to others. Superuser only.",
    feature: securityFeature,
    area: "admin",
    module: "security",
    resource: "delegation",
    verb: "configure",
  },
  {
    action: repairAction,
    label: "Repair security containers",
    description:
      "Tag and revive the four path segments above the security entities of a tenant seeded before they were protected. Superuser only.",
    feature: securityFeature,
    area: "admin",
    module: "security",
    resource: "containers",
    verb: "configure",
  },
  {
    action: bootstrapAction,
    label: "Seed the first Superuser",
    description:
      "Make the seed actor the tenant's first Superuser. Held only through the admin-written membership row, while the tenant has no Superuser.",
    feature: securityFeature,
    area: "admin",
    module: "security",
    resource: "bootstrap",
    verb: "configure",
  },
];
