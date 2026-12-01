import test from "node:test";
import assert from "node:assert/strict";
import {
  evaluate,
  normalizeInstant,
  ruleOutcome,
  type Criterion,
  type Operator,
  type Rule,
} from "../src/rules";

const rules: Rule<"department" | "active">[] = [
  {
    id: "sales",
    when: "all",
    criteria: [
      { field: "department", operator: "equals", value: "Sales" },
      { field: "active", operator: "equals", value: true },
    ],
    then: "include",
  },
  {
    id: "restricted",
    when: "any",
    criteria: [
      { field: "department", operator: "equals", value: "Sales" },
      { field: "active", operator: "differs", value: true },
    ],
    then: "exclude",
  },
];

const allOperators: Operator[] = [
  "equals",
  "differs",
  "less",
  "lessOrEqual",
  "greater",
  "greaterOrEqual",
];
const single = (
  criterion: Criterion<string>,
  then: Rule<string>["then"] = "include",
): Rule<string> => ({ id: "only", when: "all", criteria: [criterion], then });

/**
 * @intent A fact whose type differs from the operand's type is unresolved under every operator, so neither "differs" nor an ordering operator can match it.
 * @guards Fail-closed typing: a string "5" or a boolean must never satisfy a numeric comparison, and a mismatch must never read as "differs" and match an exclusion by accident.
 */
void test("a type mismatch is unresolved under every operator", () => {
  const mismatches: [unknown, Criterion<string>["value"]][] = [
    ["5", 5],
    [5, "5"],
    [true, 5],
    [1, true],
    ["true", true],
    [null, "x"],
    [undefined, 5],
  ];

  for (const [fact, value] of mismatches) {
    for (const operator of allOperators) {
      assert.equal(
        ruleOutcome(
          { f: fact as number },
          single({ field: "f", operator, value }),
        ),
        "unresolved",
        `${String(fact)} vs ${String(value)} ${operator}`,
      );
    }
  }
});

/**
 * @intent A number fact that is not finite is unresolved, and a fact inherited from the prototype chain does not count as present.
 * @guards Fail-closed numerics and prototype safety: NaN or Infinity must not order against an operand, and a polluted prototype must not supply a fact.
 */
void test("non-finite and inherited facts are unresolved", () => {
  for (const fact of [Number.NaN, Infinity, -Infinity]) {
    for (const operator of allOperators) {
      assert.equal(
        ruleOutcome(
          { level: fact },
          single({ field: "level", operator, value: 3 }),
        ),
        "unresolved",
      );
    }
  }

  const inherited = Object.create({ level: 5 }) as Record<string, number>;
  assert.equal(
    ruleOutcome(
      inherited,
      single({ field: "level", operator: "equals", value: 5 }),
    ),
    "unresolved",
  );
});

/**
 * @intent An ordering operator on a text or boolean operand never matches and is unresolved, even when the fact is present and of the right type.
 * @guards Fail-closed operators: a rule the schema would reject, if it reached the engine, must not match or differ into an exclusion or inclusion.
 */
void test("ordering on text or boolean is unresolved", () => {
  for (const operator of allOperators.slice(2)) {
    assert.equal(
      ruleOutcome({ f: "b" }, single({ field: "f", operator, value: "a" })),
      "unresolved",
    );
    assert.equal(
      ruleOutcome({ f: true }, single({ field: "f", operator, value: false })),
      "unresolved",
    );
  }
});

/**
 * @intent A criterion compared as an instant treats text that is not a real UTC calendar instant as unresolved on either side, including a nonexistent date and a non-UTC offset.
 * @guards Fail-closed instants: lexical or Date-rollover comparison of malformed timestamps must not decide access.
 */
void test("malformed instants are unresolved", () => {
  const bad = [
    "2024-02-30T00:00:00Z",
    "2024-13-01T00:00:00Z",
    "2024-01-01T24:00:00Z",
    "2024-01-01T00:00:00+01:00",
    "2024-01-01T00:00:00",
    "2024-01-01",
    "yesterday",
    "2024-01-01T00:00:00.1234567Z",
  ];

  for (const text of bad) {
    assert.equal(normalizeInstant(text), undefined, text);
    assert.equal(
      ruleOutcome(
        { at: text },
        single({
          field: "at",
          operator: "greater",
          value: "2020-01-01T00:00:00Z",
          kind: "instant",
        }),
      ),
      "unresolved",
    );
    assert.equal(
      ruleOutcome(
        { at: "2020-01-01T00:00:00Z" },
        single({ field: "at", operator: "less", value: text, kind: "instant" }),
      ),
      "unresolved",
    );
  }
});

/**
 * @intent A kind that disagrees with the operand's own type, such as number over a string value, is unresolved rather than coerced.
 * @guards No coercion: a stored operand of the wrong type must not be reinterpreted into a match.
 */
void test("a declared kind never coerces the operand", () => {
  assert.equal(
    ruleOutcome(
      { level: 5 },
      single({
        field: "level",
        operator: "equals",
        value: "5",
        kind: "number",
      }),
    ),
    "unresolved",
  );
  assert.equal(
    ruleOutcome(
      { level: "5" },
      single({
        field: "level",
        operator: "equals",
        value: "5",
        kind: "number",
      }),
    ),
    "unresolved",
  );
});

/**
 * @intent A rule with no criteria is refused with an error instead of vacuously matching.
 * @guards Deny-by-default: an empty "all" rule must never include everyone and an empty exclude must never be silently skipped.
 */
void test("a rule without criteria throws", () => {
  assert.throws(
    () =>
      ruleOutcome(
        {},
        {
          id: "empty",
          when: "all",
          criteria: [] as unknown as Rule<string>["criteria"],
          then: "include",
        },
      ),
    /at least one criterion/,
  );
});

/**
 * @intent A matching exclude rule overrides a matching include rule whatever the rule order, and both rule ids are still reported.
 * @guards Deny-by-default cohort membership: an exclusion must never be defeated by rule ordering, and the explanation must keep both reasons.
 */
void test("exclusion wins regardless of order and both reasons survive", () => {
  for (const ordered of [rules, [...rules].reverse()]) {
    assert.deepEqual(evaluate({ department: "Sales", active: true }, ordered), {
      included: false,
      includedBy: ["sales"],
      excludedBy: ["restricted"],
    });
  }
});

/**
 * @intent An include rule with when "all" matches only when every criterion holds, so one failing criterion leaves the subject outside.
 * @guards Over-inclusion: an "all" rule degrading into "any" would admit subjects that miss a criterion.
 */
void test("an all-rule needs every criterion to hold", () => {
  const sales = rules.slice(0, 1);
  assert.equal(
    evaluate({ department: "Sales", active: true }, sales).included,
    true,
  );
  assert.deepEqual(evaluate({ department: "Sales", active: false }, sales), {
    included: false,
    includedBy: [],
    excludedBy: [],
  });
});

/**
 * @intent A fact that is absent or of the wrong type leaves a criterion unresolved, so neither differs nor equals matches and the subject stays outside with no reasons.
 * @guards Fail-closed rules: a missing fact must not satisfy an "exclude differs" or "include" rule in either direction.
 */
void test("absent or mistyped facts resolve nothing and the default is outside", () => {
  assert.deepEqual(evaluate({}, rules), {
    included: false,
    includedBy: [],
    excludedBy: [],
  });
  assert.deepEqual(
    evaluate({ active: "yes" as unknown as boolean }, rules.slice(1)),
    { included: false, includedBy: [], excludedBy: [] },
  );
});

/**
 * @intent All six operators order numbers correctly at, below and above the operand, with negative and fractional values.
 * @guards Operator semantics ported from synapse.api Comparison: an off-by-one boundary (less vs lessOrEqual) would admit or exclude the wrong subjects.
 */
void test("numeric operators order around the operand", () => {
  const table: [Operator, number, boolean][] = [
    ["equals", 3, true],
    ["equals", 2, false],
    ["differs", 3, false],
    ["differs", 2, true],
    ["less", 2, true],
    ["less", 3, false],
    ["lessOrEqual", 3, true],
    ["lessOrEqual", 4, false],
    ["greater", 4, true],
    ["greater", 3, false],
    ["greaterOrEqual", 3, true],
    ["greaterOrEqual", 2, false],
    ["less", -1.5, true],
    ["greater", 2.5, false],
  ];

  for (const [operator, fact, expected] of table) {
    assert.equal(
      ruleOutcome(
        { level: fact },
        single({ field: "level", operator, value: 3 }),
      ),
      expected ? "matches" : "misses",
      `${fact} ${operator} 3`,
    );
  }
});

/**
 * @intent Instants compare by time at microsecond precision and equal instants written with different fraction widths are equal.
 * @guards Instant ordering: comparing raw strings would mis-order "…:00Z" against "…:00.5Z" and treat equal instants as different.
 */
void test("instants order by time and ignore fraction width", () => {
  const at = (operator: Operator, fact: string, value: string) =>
    ruleOutcome(
      { at: fact },
      single({ field: "at", operator, value, kind: "instant" }),
    );
  assert.equal(
    at("equals", "2024-05-01T10:00:00Z", "2024-05-01T10:00:00.000000Z"),
    "matches",
  );
  assert.equal(
    at("less", "2024-05-01T10:00:00Z", "2024-05-01T10:00:00.5Z"),
    "matches",
  );
  assert.equal(
    at("greater", "2024-05-01T10:00:00.000002Z", "2024-05-01T10:00:00.000001Z"),
    "matches",
  );
  assert.equal(
    at("greaterOrEqual", "2024-05-01T09:59:59.999999Z", "2024-05-01T10:00:00Z"),
    "misses",
  );
  assert.equal(
    at("less", "2023-12-31T23:59:59Z", "2024-01-01T00:00:00Z"),
    "matches",
  );
  assert.equal(
    normalizeInstant("2024-02-29T00:00:00Z"),
    "2024-02-29T00:00:00.000000Z",
  );
  assert.equal(normalizeInstant("2023-02-29T00:00:00Z"), undefined);
});

/**
 * @intent With "any" a definite match beats an unresolved criterion, with "all" a definite miss beats one, and otherwise an unresolved criterion leaves the rule unresolved, for typed criteria too.
 * @guards Three-valued logic: an unresolved criterion must neither be read as false for an "any" exclusion nor as true for an "all" inclusion.
 */
void test("typed criteria combine in three-valued logic", () => {
  const level: Criterion<string> = {
    field: "level",
    operator: "greater",
    value: 3,
  };
  const unknown: Criterion<string> = {
    field: "gone",
    operator: "equals",
    value: 1,
  };
  const anyRule = (
    ...criteria: [Criterion<string>, ...Criterion<string>[]]
  ): Rule<string> => ({ id: "r", when: "any", criteria, then: "exclude" });
  const allRule = (
    ...criteria: [Criterion<string>, ...Criterion<string>[]]
  ): Rule<string> => ({ id: "r", when: "all", criteria, then: "include" });
  assert.equal(ruleOutcome({ level: 5 }, anyRule(unknown, level)), "matches");
  assert.equal(
    ruleOutcome({ level: 1 }, anyRule(unknown, level)),
    "unresolved",
  );
  assert.equal(ruleOutcome({ level: 1 }, allRule(unknown, level)), "misses");
  assert.equal(
    ruleOutcome({ level: 5 }, allRule(unknown, level)),
    "unresolved",
  );
});

/**
 * @intent Whatever order the rules are listed in, every permutation of three include and exclude rules yields the same decision and the same reason sets; position carries no meaning.
 * @guards Exclusion-wins precedence (spec §5.6, D-9): a first-match-wins or last-match-wins regression would make a reordered rule list change who is included.
 */
void test("rule order never changes the decision", () => {
  const ruleSet: Rule<string>[] = [
    {
      id: "inc",
      when: "all",
      criteria: [{ field: "level", operator: "greaterOrEqual", value: 2 }],
      then: "include",
    },
    {
      id: "exc",
      when: "all",
      criteria: [{ field: "level", operator: "greater", value: 4 }],
      then: "exclude",
    },
    {
      id: "inc2",
      when: "all",
      criteria: [{ field: "level", operator: "less", value: 10 }],
      then: "include",
    },
  ];
  const permutations = (items: Rule<string>[]): Rule<string>[][] =>
    items.length <= 1
      ? [items]
      : items.flatMap((item, index) =>
          permutations([
            ...items.slice(0, index),
            ...items.slice(index + 1),
          ]).map((rest) => [item, ...rest]),
        );

  const outcome = (level: number, ordered: Rule<string>[]) => {
    const result = evaluate({ level }, ordered);
    return {
      included: result.included,
      includedBy: [...result.includedBy].sort(),
      excludedBy: [...result.excludedBy].sort(),
    };
  };

  for (const level of [1, 3, 5, 11]) {
    const [first, ...others] = permutations(ruleSet);

    for (const ordered of others) {
      assert.deepEqual(outcome(level, ordered), outcome(level, first ?? []));
    }
  }

  assert.deepEqual(outcome(5, ruleSet), {
    included: false,
    includedBy: ["inc", "inc2"],
    excludedBy: ["exc"],
  });
  assert.deepEqual(outcome(3, ruleSet), {
    included: true,
    includedBy: ["inc", "inc2"],
    excludedBy: [],
  });
});
