import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { VerifiedTenantContext } from "../src/contracts/context";
import { OnAdd, OnRemove, OnSet, Registry } from "../src";
import type { Observation } from "../src/ecs/observer";
import { unwrapCapability } from "../src/ecs/transaction-capability";

const meta = { description: "test value", secondUse: "another test value" };

/** Vocabulary the Session surface tests share: tags, components, a pair component, a relationship. */
export function surfaceVocabulary() {
  const registry = new Registry();
  const A = registry.tag("A");
  const B = registry.tag("B");
  const Stage = registry.tag("Stage");
  const Count = registry.component("Count", z.number().int(), meta);
  const Rating = registry.component("Rating", z.number(), meta);
  const Score = registry.component("Score", z.number().default(0), meta);
  registry.setInheritance(Score, "inherit");
  const Base = registry.tag("Base");
  registry.setInheritance(Base, "inherit");
  const Link = registry.relationship("Link");
  return { registry, A, B, Stage, Count, Rating, Score, Base, Link };
}

export type SurfaceVocabulary = ReturnType<typeof surfaceVocabulary>;

export const context = () =>
  ({ tenantId: randomUUID(), actorId: randomUUID() }) as VerifiedTenantContext;

/** Install a row filter on a transaction capability, the way an authorized read does. */
export function restrictRows(
  tx: object,
  allowed: (id: string) => boolean,
): void {
  const raw = unwrapCapability(tx);

  if (!raw) {
    throw new Error("not a transaction capability");
  }

  raw.restrictRows(async (id) => allowed(id));
}

/** `Event:Definition` for a transaction observation, to compare event order. */
export function labelOf(observation: Observation): string {
  const event =
    observation.event === OnAdd
      ? "OnAdd"
      : observation.event === OnSet
        ? "OnSet"
        : observation.event === OnRemove
          ? "OnRemove"
          : String(observation.event);
  const id = observation.id;
  const name = !id ? "" : id.kind === "pair" ? id.definition.name : id.name;
  return name ? `${event}:${name}` : event;
}
