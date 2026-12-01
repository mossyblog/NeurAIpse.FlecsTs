type Value = string | number | boolean;

/** The type a criterion compares in; `instant` is an ISO-8601 UTC timestamp carried as a string. */
export type OperandKind = "text" | "number" | "boolean" | "instant";
export type Operator =
  | "equals"
  | "differs"
  | "less"
  | "lessOrEqual"
  | "greater"
  | "greaterOrEqual";
export interface Criterion<Field extends string> {
  field: Field;
  operator: Operator;
  value: Value;
  /** Defaults to the type of `value`; set it to compare a string fact as an instant. */
  kind?: OperandKind;
}
export interface Rule<Field extends string> {
  id: string;
  when: "all" | "any";
  criteria: readonly [Criterion<Field>, ...Criterion<Field>[]];
  then: "include" | "exclude";
}

const instantPattern =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?Z$/;

/**
 * Canonical form of a UTC instant, `YYYY-MM-DDTHH:mm:ss.ffffffZ`, or `undefined` when the text is not
 * a real calendar instant. The fixed width makes string order equal time order at microsecond precision.
 */
export function normalizeInstant(text: string): string | undefined {
  const parts = instantPattern.exec(text);

  if (!parts) {
    return undefined;
  }

  const [year, month, day, hour, minute, second] = parts
    .slice(1, 7)
    .map(Number);
  const probe = new Date(0);
  probe.setUTCFullYear(year ?? 0, (month ?? 1) - 1, day);
  probe.setUTCHours(hour ?? 0, minute, second);

  if (
    probe.getUTCFullYear() !== year ||
    probe.getUTCMonth() !== (month ?? 1) - 1 ||
    probe.getUTCDate() !== day ||
    probe.getUTCHours() !== hour ||
    probe.getUTCMinutes() !== minute ||
    probe.getUTCSeconds() !== second
  ) {
    return undefined;
  }

  return `${text.slice(0, 19)}.${(parts[7] ?? "").padEnd(6, "0")}Z`;
}

/** The comparable form of `value` in `kind`, or `undefined` when it is not of that type. */
function operand(kind: OperandKind, value: unknown): Value | undefined {
  switch (kind) {
    case "text":
      return typeof value === "string" ? value : undefined;
    case "boolean":
      return typeof value === "boolean" ? value : undefined;
    case "number":
      return typeof value === "number" && Number.isFinite(value)
        ? value
        : undefined;
    case "instant":
      return typeof value === "string" ? normalizeInstant(value) : undefined;
  }
}

function kindOf(criterion: Criterion<string>): OperandKind {
  return (
    criterion.kind ??
    (typeof criterion.value === "string"
      ? "text"
      : typeof criterion.value === "number"
        ? "number"
        : "boolean")
  );
}

/** A comparison's result, or `undefined` when the fact is absent or not of the criterion's type. */
function compare<Field extends string>(
  facts: Readonly<Partial<Record<Field, Value>>>,
  criterion: Criterion<Field>,
): boolean | undefined {
  if (!Object.hasOwn(facts, criterion.field)) {
    return undefined;
  }

  const kind = kindOf(criterion);
  const actual = operand(kind, facts[criterion.field]);
  const expected = operand(kind, criterion.value);

  if (actual === undefined || expected === undefined) {
    return undefined;
  }

  switch (criterion.operator) {
    case "equals":
      return actual === expected;
    case "differs":
      return actual !== expected;
  }

  // Ordering is defined only for numbers and instants; other kinds never match.
  if (kind !== "number" && kind !== "instant") {
    return undefined;
  }

  switch (criterion.operator) {
    case "less":
      return actual < expected;
    case "lessOrEqual":
      return actual <= expected;
    case "greater":
      return actual > expected;
    case "greaterOrEqual":
      return actual >= expected;
  }
}

/** Distinguish an unresolved comparison from a definite nonmatch. */
export function ruleOutcome<Field extends string>(
  facts: Readonly<Partial<Record<Field, Value>>>,
  rule: Rule<Field>,
): "matches" | "misses" | "unresolved" {
  if (!rule.criteria.length) {
    throw new Error("A rule needs at least one criterion");
  }

  const outcomes = rule.criteria.map((criterion) => compare(facts, criterion));

  if (rule.when === "all" && outcomes.includes(false)) {
    return "misses";
  }

  if (rule.when === "any" && outcomes.includes(true)) {
    return "matches";
  }

  if (outcomes.includes(undefined)) {
    return "unresolved";
  }

  return rule.when === "all" ? "matches" : "misses";
}

/**
 * Evaluate one subject against the rules for one target cohort.
 * Any matching exclude rule defeats every include rule; rule order carries no meaning.
 * @param facts - Subject facts keyed by field.
 * @param rules - Cohort rules to evaluate.
 * @returns The inclusion decision and matching include and exclude rule IDs.
 */
export function evaluate<Field extends string>(
  facts: Readonly<Partial<Record<Field, Value>>>,
  rules: readonly Rule<Field>[],
) {
  const includedBy: string[] = [];
  const excludedBy: string[] = [];

  for (const rule of rules) {
    if (ruleOutcome(facts, rule) === "matches") {
      const reasons = rule.then === "include" ? includedBy : excludedBy;
      reasons.push(rule.id);
    }
  }

  return {
    included: includedBy.length > 0 && excludedBy.length === 0,
    includedBy,
    excludedBy,
  };
}
