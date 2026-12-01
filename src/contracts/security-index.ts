import type { RouteContract } from "./routes";
import {
  securityAssignmentRoutes,
  securityDelegationRoutes,
  securityHoldRoutes,
} from "./security-assignments";
import { securityChoiceRoutes } from "./security-choices";
import { securityCohortRoutes } from "./security-cohorts";
import { securityDiscoveryRoutes } from "./security-discovery";
import { securityMaintenanceRoutes } from "./security-maintenance";
import { securityMeRoutes } from "./security-me";
import { securityCatalogueRoutes, securityHolderRoutes } from "./security-read";
import { securityRoleRoutes } from "./security-roles";
import { securityRuleRoutes } from "./security-rules";
import { securitySubjectRoutes } from "./security-subjects";

export * from "./security";
export * from "./security-model";
export * from "./security-bootstrap";
export * from "./security-subjects";
export * from "./security-roles";
export * from "./security-cohorts";
export * from "./security-assignments";
export * from "./security-rules";
export * from "./security-choices";
export * from "./security-discovery";
export * from "./security-read";
export * from "./security-maintenance";
export * from "./security-me";

/** Every HTTP route descriptor owned by the FlecsTs security RBAC slice. */
export const securityRoutes: readonly RouteContract[] = Object.freeze([
  ...Object.values(securitySubjectRoutes),
  ...Object.values(securityRoleRoutes),
  ...Object.values(securityCohortRoutes),
  ...Object.values(securityAssignmentRoutes),
  ...Object.values(securityHoldRoutes),
  ...Object.values(securityDelegationRoutes),
  ...Object.values(securityCatalogueRoutes),
  ...Object.values(securityHolderRoutes),
  ...Object.values(securityMaintenanceRoutes),
  ...Object.values(securityRuleRoutes),
  ...Object.values(securityChoiceRoutes),
  ...Object.values(securityDiscoveryRoutes),
  ...Object.values(securityMeRoutes),
]);
