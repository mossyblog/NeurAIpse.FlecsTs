import { actorIdSchema } from "../contracts/context";
import { actionSchema } from "../contracts/security-catalogue";
import { protectChildren, versionComponent } from "../index";
import type { Registry } from "../index";
import { registerSecurityComponent } from "./vocabulary";
export type {
  SecurityFactField,
  SecurityFacts,
  SecurityRules,
} from "../contracts/security";

export function securitySubjectPath(actor: string): string {
  return `Security::Subject::${actorIdSchema.parse(actor).toLowerCase()}`;
}

/** The per-tenant anchor entity: the lock target for security invariants (spec §5.8). */
export const securityRootPath = "Security::Root";

/** The system role whose holders are Superusers (spec §5.4, D-1). */
export const securitySuperuserRolePath = "Security::Role::superuser";

/** The label the system role `Superuser` carries; written once, by the seed command, on the role it creates. */
export const superuserRoleLabel = "Superuser";

/** The built-in system role whose rules apply to every active Subject in the tenant. */
export const securityEveryoneRolePath = "Security::Role::everyone";

/** Display label of the built-in Everyone role. */
export const everyoneRoleLabel = "Everyone";

export const securityRootContainerPath = "Security";
export const securitySubjectContainerPath = "Security::Subject";
export const securityRoleContainerPath = "Security::Role";
export const securityPermissionContainerPath = "Security::Permission";

/**
 * The four path segments above every Subject, Role and Permission entity (D-66): `Security` and the three below it. Each
 * carries the `Container` tag, which the security slice owns and protects, so only its commands can archive, rename or
 * put a child under one.
 */
export const securityContainerPaths = [
  securityRootContainerPath,
  securitySubjectContainerPath,
  securityRoleContainerPath,
  securityPermissionContainerPath,
] as const;

export function securityPermissionPath(action: string): string {
  return `Security::Permission::${actionSchema.parse(action)}`;
}

export function registerSecurityDefinitions(registry: Registry) {
  return {
    subject: registry.tag("Subject"),
    role: registry.tag("Role"),
    cohort: registry.tag("Cohort"),
    permission: registry.tag("Permission"),
    receives: registry.relationship("Receives"),
    assigns: registry.relationship("Assigns"),
    grants: registry.relationship("Grants"),
    delegates: registry.relationship("Delegates"),
    state: registerSecurityComponent(registry, "State"),
    facts: registerSecurityComponent(registry, "Attributes"),
    policy: registerSecurityComponent(registry, "Policy"),
    action: registerSecurityComponent(registry, "Action"),
    version: versionComponent(registry),
    // Added for the security module (spec §5.2); registered last so earlier definitions keep their order.
    root: registry.tag("Root"),
    system: registry.tag("System"),
    holds: registry.relationship("Holds"),
    label: registerSecurityComponent(registry, "Label"),
    assignment: registerSecurityComponent(registry, "Assignment"),
    grant: registerSecurityComponent(registry, "Grant"),
    // D-66: marks a path segment of the security tree; an entity carrying it takes children only from security's commands.
    container: protectChildren(registry.tag("Container")),
    // Security v3: ordered access rules, cohort opt-in settings, role membership policies and subject schedules.
    accessRule: registry.tag("AccessRule"),
    appliesTo: registry.relationship("AppliesTo"),
    accessRuleSpec: registerSecurityComponent(registry, "AccessRuleSpec"),
    cohortAssignment: registerSecurityComponent(registry, "CohortAssignment"),
    subjectSchedule: registerSecurityComponent(registry, "SubjectSchedule"),
    rolePolicy: registerSecurityComponent(registry, "RolePolicy"),
  };
}

export type SecurityDefinitions = ReturnType<
  typeof registerSecurityDefinitions
>;
