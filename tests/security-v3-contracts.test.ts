import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import {
  accessCheckResultSchema,
  roleMembershipPolicySchema,
  securityFactsSchema,
  securityRulesSchema,
} from "../src/contracts/security";
import {
  accessRuleScopeSchema,
  matchingCatalogueActions,
  permissionDeclarationSchema,
  permissionVerbSchema,
} from "../src/contracts/security-catalogue";
import {
  securityApprovalDecisionPlan,
  securityChoiceRoutes,
  securityOptInRequestPlan,
  securityOptOutPlan,
} from "../src/contracts/security-choices";
import {
  securityAccessCheckPlan,
  securityDiscoveryRoutes,
  securityFactsSavePlan,
  securityHypotheticalPreviewPlan,
} from "../src/contracts/security-discovery";
import {
  accessRuleSpecSchema,
  cohortAssignmentSchema,
  defaultCohortAssignment,
  defaultSubjectSchedule,
  resolveCohortAssignment,
  resolveSubjectSchedule,
  subjectScheduleSchema,
  subjectStateSchema,
} from "../src/contracts/security-model";
import {
  securityAccessRuleRegistrationPlan,
  securityAccessRuleReorderPlan,
  securityRuleRoutes,
} from "../src/contracts/security-rules";
import { InvariantError, Registry } from "../src";
import type { PermissionDeclaration } from "../src";
import { buildPermissionCatalogue } from "../src/ecs/permission-catalogue";
import {
  everyoneRoleLabel,
  registerSecurityDefinitions,
  securityEveryoneRolePath,
  securityRootPath,
  securitySuperuserRolePath,
} from "../src/security";
import { securityPermissions } from "../src/security/permissions";
import { securityVocabulary } from "../src/vocabulary/security";

const at = "2030-01-01T00:00:00.000Z";
const later = "2030-06-01T00:00:00.000Z";

const financePermissions: readonly PermissionDeclaration[] = [
  {
    action: "orders.save",
    label: "Save orders",
    area: "finance",
    module: "orders",
    resource: "order",
    verb: "create",
  },
  {
    action: "orders.read",
    label: "Read orders",
    area: "finance",
    module: "orders",
    resource: "order",
    verb: "view",
  },
];

const notesPermissions: readonly PermissionDeclaration[] = [
  {
    action: "notes.save",
    label: "Save notes",
    area: "workspace",
    module: "notes",
    resource: "note",
    verb: "edit",
  },
  {
    action: "notes.read",
    label: "Read notes",
    area: "workspace",
    module: "notes",
    resource: "note",
    verb: "view",
  },
];

const peoplePermissions: readonly PermissionDeclaration[] = [
  {
    action: "member.read",
    label: "Read members",
    area: "people",
    module: "directory",
    resource: "profile",
    verb: "view",
  },
  {
    action: "member.compensation.read",
    label: "Read member compensation",
    area: "people",
    module: "directory",
    resource: "compensation",
    verb: "view",
  },
  {
    action: "member.compensation.save",
    label: "Save member compensation",
    area: "people",
    module: "directory",
    resource: "compensation",
    verb: "edit",
  },
];

function builtInCatalogue() {
  return buildPermissionCatalogue([
    { slice: "orders", declarations: financePermissions },
    { slice: "notes", declarations: notesPermissions },
    { slice: "directory", declarations: peoplePermissions },
    { slice: "security", declarations: securityPermissions },
  ]);
}

/**
 * @intent matchingCatalogueActions resolves all, area, module, resource and action scopes, filters by verbs, always excludes security.bootstrap and caller-provided exclusions, and preserves catalogue order.
 * @guards Security v3 scope matching: ordered access rules must never accidentally grant security.bootstrap, must narrow cleanly by hierarchy and verb, and must stay deterministic.
 */
void test("matchingCatalogueActions resolves scopes, verbs, and bootstrap exclusion", () => {
  const catalogue = builtInCatalogue();

  const allActions = matchingCatalogueActions(catalogue, { kind: "all" });
  assert.ok(allActions.includes("orders.read"));
  assert.ok(allActions.includes("security.preview"));
  assert.equal(allActions.includes("security.bootstrap"), false);

  // Even an explicit action scope for security.bootstrap is excluded.
  assert.deepEqual(
    matchingCatalogueActions(catalogue, {
      kind: "action",
      action: "security.bootstrap",
    }),
    [],
  );

  // Area scope
  assert.deepEqual(
    matchingCatalogueActions(catalogue, { kind: "area", area: "finance" }),
    ["orders.save", "orders.read"],
  );

  // Module scope with verb filter
  assert.deepEqual(
    matchingCatalogueActions(
      catalogue,
      { kind: "module", area: "people", module: "directory" },
      ["view"],
    ),
    ["member.read", "member.compensation.read"],
  );

  // Resource scope
  assert.deepEqual(
    matchingCatalogueActions(catalogue, {
      kind: "resource",
      area: "people",
      module: "directory",
      resource: "compensation",
    }),
    ["member.compensation.read", "member.compensation.save"],
  );

  // Multiple scopes + excludeActions + array input
  assert.deepEqual(
    matchingCatalogueActions(
      catalogue.entries,
      [
        { kind: "area", area: "workspace" },
        { kind: "action", action: "orders.read" },
      ],
      undefined,
      ["notes.save"],
    ),
    ["orders.read", "notes.read"],
  );

  // Empty scope list yields no matches
  assert.deepEqual(matchingCatalogueActions(catalogue, []), []);
});

/**
 * @intent Every module permission declaration includes area, module, resource and verb metadata and validates cleanly through permissionDeclarationSchema and buildPermissionCatalogue.
 * @guards Catalogue completeness: registered modules must carry structured metadata so area/module/resource/verb access rules work cleanly.
 */
void test("built-in module permissions carry valid catalogue metadata", () => {
  const catalogue = builtInCatalogue();
  assert.equal(catalogue.entries.length, 16);

  for (const entry of catalogue.entries) {
    assert.ok(
      permissionDeclarationSchema.safeParse({
        action: entry.action,
        label: entry.label,
        ...(entry.description ? { description: entry.description } : {}),
        ...(entry.feature ? { feature: entry.feature } : {}),
        area: entry.area,
        module: entry.module,
        resource: entry.resource,
        verb: entry.verb,
      }).success,
      entry.action,
    );
    assert.ok(entry.area && entry.module && entry.resource, entry.action);
    assert.ok(permissionVerbSchema.safeParse(entry.verb).success, entry.action);
  }
});

/**
 * @intent src/contracts/security-catalogue.ts imports only zod and ./context and never imports routes, security-model or server internals.
 * @guards Neutrality boundary (lint/ecs-boundary.mjs): security-catalogue is a neutral contract imported by the ECS engine, so it must stay free of feature modules.
 */
void test("security-catalogue.ts remains strictly neutral", () => {
  const source = readFileSync(
    path.resolve(process.cwd(), "src/contracts/security-catalogue.ts"),
    "utf8",
  );
  const imports = [...source.matchAll(/from\s+["']([^"']+)["']/g)].map(
    (match) => match[1],
  );
  assert.deepEqual(imports.sort(), ["./context", "zod"]);
});

/**
 * @intent Security v3 model schemas (SubjectState, CohortAssignment, AccessRuleSpec, SubjectSchedule, RoleMembershipPolicy, expanded SecurityFacts, AccessCheckResult) enforce strictness, bounds, ordering invariants and defaults.
 * @guards Contract integrity: malformed states, entity IDs inside AccessRuleSpec, inverted subject schedules and unknown keys are rejected before reaching storage.
 */
void test("security v3 model and policy schemas validate invariants and defaults", () => {
  assert.equal(subjectStateSchema.parse("invited"), "invited");
  assert.equal(subjectStateSchema.safeParse("deleted").success, false);

  assert.equal(resolveCohortAssignment(undefined), defaultCohortAssignment);
  assert.deepEqual(
    cohortAssignmentSchema.parse({
      kind: "optIn",
      approval: "required",
      defaultOptedIn: false,
    }),
    { kind: "optIn", approval: "required", defaultOptedIn: false },
  );

  assert.equal(
    accessRuleSpecSchema.safeParse({
      effect: "allow",
      priority: 100,
      scope: { kind: "module", area: "finance", module: "invoicing" },
      verbs: ["view"],
      expiresAt: at,
      note: "Read-only finance access",
    }).success,
    true,
  );
  assert.equal(
    accessRuleSpecSchema.safeParse({
      effect: "allow",
      priority: 10,
      scope: { kind: "all" },
      targetId: randomUUID(),
    }).success,
    false,
  );
  assert.equal(
    accessRuleScopeSchema.safeParse({ kind: "area", area: "  " }).success,
    false,
  );

  assert.equal(resolveSubjectSchedule(undefined), defaultSubjectSchedule);
  assert.equal(
    subjectScheduleSchema.safeParse({ startsAt: at, offboardAt: later })
      .success,
    true,
  );
  assert.equal(
    subjectScheduleSchema.safeParse({ startsAt: later, offboardAt: at })
      .success,
    false,
  );

  const facts = securityFactsSchema.parse({
    department: "Finance",
    email: "alex@example.com",
    jobTitle: "Controller",
    team: "AP",
    site: "Sydney",
  });
  assert.equal(facts.email, "alex@example.com");
  assert.equal(
    securityRulesSchema.safeParse([
      {
        key: "sydney-ap",
        when: "all",
        criteria: [
          { field: "site", operator: "equals", value: "Sydney" },
          { field: "team", operator: "equals", value: "AP" },
        ],
        then: "include",
      },
    ]).success,
    true,
  );

  assert.equal(
    roleMembershipPolicySchema.safeParse({
      include: [
        {
          key: "controllers",
          when: "all",
          criteria: [
            { field: "jobTitle", operator: "equals", value: "Controller" },
          ],
          then: "include",
        },
      ],
      approvalRequired: true,
      autoJoin: false,
    }).success,
    true,
  );

  assert.equal(
    accessCheckResultSchema.safeParse({
      actor: randomUUID(),
      action: "invoice.read",
      allowed: true,
      state: "active",
      steps: [
        {
          tier: "roleRule",
          targetKind: "role",
          targetId: randomUUID(),
          effect: "allow",
          scope: { kind: "area", area: "finance" },
          matched: true,
          deciding: true,
          reason: "Matched finance rule",
          priority: 10,
        },
      ],
      evaluatedAt: at,
    }).success,
    true,
  );
});

/**
 * @intent Security v3 rule, choice and discovery contract plans validate target invariants and declare fluent non-CRUD route names without registering into apiRoutes yet.
 * @guards Wave 1 contract boundaries: rule target constraints hold and route names obey non-CRUD naming.
 */
void test("security v3 rule, choice and discovery contracts validate cleanly", () => {
  const roleId = randomUUID();
  const actor = randomUUID();

  assert.equal(
    securityAccessRuleRegistrationPlan.safeParse({
      targetKind: "role",
      targetId: roleId,
      spec: { effect: "allow", priority: 1, scope: { kind: "all" } },
    }).success,
    true,
  );
  assert.equal(
    securityAccessRuleRegistrationPlan.safeParse({
      targetKind: "role",
      spec: { effect: "allow", priority: 1, scope: { kind: "all" } },
    }).success,
    false,
  );
  assert.equal(
    securityAccessRuleRegistrationPlan.safeParse({
      targetKind: "everyone",
      targetId: roleId,
      spec: { effect: "deny", priority: 1, scope: { kind: "all" } },
    }).success,
    false,
  );
  assert.equal(
    securityAccessRuleReorderPlan.safeParse({
      items: [
        { ruleId: randomUUID(), version: 0, priority: 10 },
        { ruleId: randomUUID(), version: 1, priority: 20 },
      ],
    }).success,
    true,
  );

  assert.equal(
    securityOptInRequestPlan.safeParse({ roleId, version: 0 }).success,
    true,
  );
  assert.equal(
    securityOptOutPlan.safeParse({ roleId, version: 0 }).success,
    true,
  );
  assert.equal(
    securityApprovalDecisionPlan.safeParse({
      decision: "approved",
      version: 1,
    }).success,
    true,
  );
  assert.equal(
    securityFactsSavePlan.safeParse({
      version: 0,
      facts: { team: "Platform" },
    }).success,
    true,
  );
  assert.equal(
    securityAccessCheckPlan.safeParse({ actor, action: "invoice.read" })
      .success,
    true,
  );
  assert.equal(
    securityHypotheticalPreviewPlan.safeParse({
      facts: { site: "Melbourne" },
      roleIds: [roleId],
    }).success,
    true,
  );

  for (const route of [
    ...Object.values(securityRuleRoutes),
    ...Object.values(securityChoiceRoutes),
    ...Object.values(securityDiscoveryRoutes),
  ]) {
    assert.equal(/\.(create|update|edit)$/.test(route.name), false, route.name);
  }
});

/**
 * @intent The v1 vocabulary registers AccessRuleSpec, CohortAssignment, RolePolicy, SubjectSchedule and updated State with dual contexts, and registerSecurityDefinitions installs accessRule, appliesTo and the new components cleanly alongside the Everyone role constants.
 * @guards Vocabulary governance and security data registration: all v3 components pass Registry validation and Everyone role path is disjoint from Root and Superuser.
 */
void test("v1 vocabulary and security definitions register v3 components and Everyone path", () => {
  const registry = new Registry(securityVocabulary);
  const defs = registry.import({
    name: "Security",
    register: registerSecurityDefinitions,
  });

  assert.ok(defs.accessRule);
  assert.ok(defs.appliesTo);
  assert.ok(defs.accessRuleSpec);
  assert.ok(defs.cohortAssignment);
  assert.ok(defs.subjectSchedule);
  assert.ok(defs.rolePolicy);

  assert.equal(securityEveryoneRolePath, "Security::Role::everyone");
  assert.equal(everyoneRoleLabel, "Everyone");
  assert.notEqual(securityEveryoneRolePath, securityRootPath);
  assert.notEqual(securityEveryoneRolePath, securitySuperuserRolePath);

  for (const name of [
    "AccessRuleSpec",
    "CohortAssignment",
    "RolePolicy",
    "SubjectSchedule",
    "State",
  ] as const) {
    const entry = securityVocabulary.components[name];
    assert.notEqual(entry.contexts[0], entry.contexts[1], name);
    assert.throws(
      () =>
        new Registry({
          version: 1,
          components: {
            ...securityVocabulary.components,
            [name]: {
              ...entry,
              contexts: [entry.contexts[0], entry.contexts[0]],
            },
          },
        }),
      InvariantError,
      name,
    );
  }
});
