import type { Path } from "./cohorts";

export type EntrySource = "personal" | "role";

/**
 * One stored allow or deny of one action, reduced to what the decision needs. A role entry already folds in its
 * assignment: it is enabled only if both edges are, and it expires at the earlier of their expiries.
 */
export type Entry = Readonly<{
  effect: "allow" | "deny";
  source: EntrySource;
  enabled: boolean;
  /** Canonical UTC instant text (`YYYY-MM-DDTHH:mm:ss.sssZ`), which orders as time does. */
  expiresAt?: string;
  /** The role route, for an entry that is reached through a role. */
  path?: Path;
}>;

/** What decided one action, when it was not simply "a role allowed it and nothing expires" (the default). */
export type ActionEffect = Readonly<{
  effect: "allow" | "deny";
  source: EntrySource;
  /** The earliest expiry among the entries that decided the action: the next instant the outcome may change. */
  expiresAt?: string;
}>;

export type Verdict = Readonly<{
  allowed: boolean;
  /** At least one active entry, or an unreadable value, decided the action. */
  decided: boolean;
  source: EntrySource;
  expiresAt?: string;
  /** The role routes whose active allows grant the action (empty when denied). */
  paths: Path[];
}>;

/** The earlier of two optional instants. */
export function earliest(
  first: string | undefined,
  second: string | undefined,
): string | undefined {
  if (first === undefined || second === undefined) {
    return first ?? second;
  }

  return first < second ? first : second;
}

/**
 * Decide one action from its entries (spec §5.6 steps 3 to 7).
 */
export function decideAction(
  entries: readonly Entry[],
  blockedBy: EntrySource | undefined,
  now: string,
  permanentOnly: boolean,
): Verdict {
  if (blockedBy) {
    return { allowed: false, decided: true, source: blockedBy, paths: [] };
  }

  const active = entries.filter(
    (entry) =>
      entry.enabled &&
      (entry.expiresAt === undefined || entry.expiresAt > now) &&
      (!permanentOnly ||
        entry.effect === "deny" ||
        entry.expiresAt === undefined),
  );

  if (!active.length) {
    return { allowed: false, decided: false, source: "role", paths: [] };
  }

  const personal = active.filter((entry) => entry.source === "personal");
  const deciding = personal.length ? personal : active;
  const allowed = personal.length
    ? personal.length === 1 && personal[0]?.effect === "allow"
    : active.some((entry) => entry.effect === "allow") &&
      !active.some((entry) => entry.effect === "deny");
  const expiresAt = deciding.reduce<string | undefined>(
    (soonest, entry) => earliest(soonest, entry.expiresAt),
    undefined,
  );
  const paths = allowed
    ? active.flatMap((entry) =>
        entry.source === "role" && entry.effect === "allow" && entry.path
          ? [entry.path]
          : [],
      )
    : [];
  return {
    allowed,
    decided: true,
    source: personal.length ? "personal" : "role",
    ...(expiresAt === undefined ? {} : { expiresAt }),
    paths,
  };
}

/**
 * The trace a decision leaves in `effects`: nothing for an action a role simply allows and that never expires.
 */
export function effectOf(verdict: Verdict): ActionEffect | undefined {
  if (
    !verdict.decided ||
    (verdict.allowed &&
      verdict.source === "role" &&
      verdict.expiresAt === undefined)
  ) {
    return undefined;
  }

  return {
    effect: verdict.allowed ? "allow" : "deny",
    source: verdict.source,
    ...(verdict.expiresAt === undefined
      ? {}
      : { expiresAt: verdict.expiresAt }),
  };
}
