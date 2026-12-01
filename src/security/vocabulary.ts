import type { z } from "zod";
import {
  roleMembershipPolicySchema,
  securityFactsSchema,
  securityRulesSchema,
} from "../contracts/security";
import { actionSchema } from "../contracts/security-catalogue";
import {
  accessRuleSpecSchema,
  assignmentSchema,
  cohortAssignmentSchema,
  grantSchema,
  labelSchema,
  subjectScheduleSchema,
  subjectStateSchema,
} from "../contracts/security-model";
import type { ApprovedComponent, Component, Registry } from "../index";

function reviewed<Schema extends z.ZodType>(
  schema: Schema,
  units: string,
  description: string,
  contexts: [string, string],
) {
  return Object.freeze({
    schema,
    units,
    description,
    contexts: Object.freeze(contexts),
  });
}

/** Reviewed ECS components owned by the security RBAC slice. */
export const securityComponents = Object.freeze({
  AccessRuleSpec: reviewed(
    accessRuleSpecSchema,
    "ordered access rule specification",
    "Effect, priority, scope, verbs, expiry and note of an ordered access rule",
    ["Security access rule", "Feature policy override"],
  ),
  Action: reviewed(
    actionSchema,
    "named action",
    "Named operation exposed by a feature",
    ["Role permission", "Operation recorded in an access audit"],
  ),
  Assignment: reviewed(
    assignmentSchema,
    "role assignment terms",
    "How a subject holds a group: kind, enablement, expiry and opt-in choice",
    ["Security role assignment", "Employee directory group membership"],
  ),
  Attributes: reviewed(
    securityFactsSchema,
    "assignment facts",
    "Tracked assignment facts for a subject",
    ["Security subject", "Employee directory cohort"],
  ),
  CohortAssignment: reviewed(
    cohortAssignmentSchema,
    "cohort role assignment terms",
    "Whether a cohort assigns a role directly or as an opt-in with optional approval",
    ["Security cohort role assignment", "Workspace group entitlement"],
  ),
  Grant: reviewed(
    grantSchema,
    "permission grant terms",
    "Whether a link allows or denies a capability, whether it is enabled, and when it expires",
    ["Security permission grant", "Feature entitlement of a plan"],
  ),
  Label: reviewed(
    labelSchema,
    "text",
    "Display text for a managed record such as a subject, role or catalogue entry",
    ["Security subject display name", "Permission catalogue entry"],
  ),
  Policy: reviewed(
    securityRulesSchema,
    "ordered group-selection rules",
    "Criteria and outcomes for selecting a group",
    ["Security cohort", "Employee directory cohort"],
  ),
  RolePolicy: reviewed(
    roleMembershipPolicySchema,
    "role membership policy",
    "Include, exclude and opt-in criteria governing membership in a role",
    ["Security role membership", "Team directory group policy"],
  ),
  State: reviewed(
    subjectStateSchema,
    "membership state",
    "Whether a membership is active, invited or suspended",
    ["Person membership", "Service membership"],
  ),
  SubjectSchedule: reviewed(
    subjectScheduleSchema,
    "subject lifecycle schedule",
    "Scheduled activation and offboarding instants and reason for a subject",
    ["Security subject lifecycle", "Contractor engagement schedule"],
  ),
} satisfies Record<string, ApprovedComponent>);

type Name = keyof typeof securityComponents;
type Value<N extends Name> = z.output<(typeof securityComponents)[N]["schema"]>;

/** Install one of the security slice's reviewed components under its stable name. */
export function registerSecurityComponent<N extends Name>(
  registry: Registry,
  name: N,
): Component<Value<N>> {
  const entry = securityComponents[name];
  const schema = entry.schema as unknown as z.ZodType<Value<N>>;
  return registry.component(name, schema, {
    description: entry.description,
    secondUse: entry.contexts[1],
    units: entry.units,
    contexts: entry.contexts,
  });
}
