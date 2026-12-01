/**
 * The decisions `explainPermissions` made over the legacy dataset (`seedLegacyData`: no `Assignment`, `Grant` or `Holds`) at the
 * commit before the resolution upgrade (d4785c3), with entity ids replaced by their names. The resolution upgrade (spec U6, D-8)
 * must reproduce every entry exactly, in this order: an absent pair value is the default, so today's data decides as it always did.
 */
export const legacyDecisions: Record<string, unknown> = {
  direct: {
    state: "active",
    cohorts: [
      {
        cohortId: "c:sales",
        included: false,
        includedBy: [],
        excludedBy: [],
        unresolvedBy: [],
      },
      {
        cohortId: "c:guarded",
        included: false,
        includedBy: [],
        excludedBy: [],
        unresolvedBy: ["NotTemporary"],
      },
    ],
    permissions: [
      [
        "invoice.read",
        [
          {
            roleId: "r:viewer",
            includedBy: [],
          },
          {
            roleId: "r:editor",
            includedBy: [],
          },
        ],
      ],
      [
        "invoice.create",
        [
          {
            roleId: "r:editor",
            includedBy: [],
          },
        ],
      ],
    ],
  },
  "both-routes": {
    state: "active",
    cohorts: [
      {
        cohortId: "c:sales",
        included: true,
        includedBy: ["InSales"],
        excludedBy: [],
        unresolvedBy: [],
      },
      {
        cohortId: "c:guarded",
        included: true,
        includedBy: ["InSales"],
        excludedBy: [],
        unresolvedBy: [],
      },
    ],
    permissions: [
      [
        "invoice.read",
        [
          {
            roleId: "r:viewer",
            includedBy: [],
          },
          {
            roleId: "r:viewer",
            cohortId: "c:guarded",
            includedBy: ["InSales"],
          },
        ],
      ],
      [
        "invoice.create",
        [
          {
            roleId: "r:sales",
            cohortId: "c:sales",
            includedBy: ["InSales"],
          },
        ],
      ],
    ],
  },
  "cohort-only": {
    state: "active",
    cohorts: [
      {
        cohortId: "c:sales",
        included: true,
        includedBy: ["InSales"],
        excludedBy: [],
        unresolvedBy: [],
      },
      {
        cohortId: "c:guarded",
        included: true,
        includedBy: ["InSales"],
        excludedBy: [],
        unresolvedBy: [],
      },
    ],
    permissions: [
      [
        "invoice.create",
        [
          {
            roleId: "r:sales",
            cohortId: "c:sales",
            includedBy: ["InSales"],
          },
        ],
      ],
      [
        "invoice.read",
        [
          {
            roleId: "r:viewer",
            cohortId: "c:guarded",
            includedBy: ["InSales"],
          },
        ],
      ],
    ],
  },
  excluded: {
    state: "active",
    cohorts: [
      {
        cohortId: "c:sales",
        included: true,
        includedBy: ["InSales"],
        excludedBy: [],
        unresolvedBy: [],
      },
      {
        cohortId: "c:guarded",
        included: false,
        includedBy: ["InSales"],
        excludedBy: ["NotTemporary"],
        unresolvedBy: [],
      },
    ],
    permissions: [
      [
        "invoice.create",
        [
          {
            roleId: "r:sales",
            cohortId: "c:sales",
            includedBy: ["InSales"],
          },
        ],
      ],
    ],
  },
  unresolved: {
    state: "active",
    cohorts: [
      {
        cohortId: "c:sales",
        included: true,
        includedBy: ["InSales"],
        excludedBy: [],
        unresolvedBy: [],
      },
      {
        cohortId: "c:guarded",
        included: false,
        includedBy: ["InSales"],
        excludedBy: [],
        unresolvedBy: ["NotTemporary"],
      },
    ],
    permissions: [
      [
        "invoice.create",
        [
          {
            roleId: "r:sales",
            cohortId: "c:sales",
            includedBy: ["InSales"],
          },
        ],
      ],
    ],
  },
  suspended: {
    state: "suspended",
    cohorts: [
      {
        cohortId: "c:sales",
        included: false,
        includedBy: [],
        excludedBy: [],
        unresolvedBy: [],
      },
      {
        cohortId: "c:guarded",
        included: false,
        includedBy: [],
        excludedBy: [],
        unresolvedBy: ["NotTemporary"],
      },
    ],
    permissions: [],
  },
  "no-roles": {
    state: "active",
    cohorts: [
      {
        cohortId: "c:sales",
        included: false,
        includedBy: [],
        excludedBy: [],
        unresolvedBy: [],
      },
      {
        cohortId: "c:guarded",
        included: false,
        includedBy: [],
        excludedBy: [],
        unresolvedBy: ["NotTemporary"],
      },
    ],
    permissions: [],
  },
  "dead-roles": {
    state: "active",
    cohorts: [
      {
        cohortId: "c:sales",
        included: false,
        includedBy: [],
        excludedBy: [],
        unresolvedBy: [],
      },
      {
        cohortId: "c:guarded",
        included: false,
        includedBy: [],
        excludedBy: [],
        unresolvedBy: ["NotTemporary"],
      },
    ],
    permissions: [],
  },
  archived: {
    state: "unresolved",
    cohorts: [],
    permissions: [],
  },
  "unknown-actor": {
    state: "unresolved",
    cohorts: [],
    permissions: [],
  },
  "proposal-empties-guarded": {
    state: "active",
    cohorts: [
      {
        cohortId: "c:sales",
        included: true,
        includedBy: ["InSales"],
        excludedBy: [],
        unresolvedBy: [],
      },
      {
        cohortId: "c:guarded",
        included: false,
        includedBy: [],
        excludedBy: [],
        unresolvedBy: [],
      },
    ],
    permissions: [
      [
        "invoice.read",
        [
          {
            roleId: "r:viewer",
            includedBy: [],
          },
        ],
      ],
      [
        "invoice.create",
        [
          {
            roleId: "r:sales",
            cohortId: "c:sales",
            includedBy: ["InSales"],
          },
        ],
      ],
    ],
  },
};
