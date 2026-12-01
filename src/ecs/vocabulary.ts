import type { z } from "zod";

/** Canonical schema and meaning shared by two reviewed application contexts. */
export type ApprovedComponent = Readonly<{
  schema: z.ZodType;
  description: string;
  units: string;
  contexts: readonly [string, string];
}>;

export type VocabularyCatalog = Readonly<{
  version: number;
  components: Readonly<Record<string, ApprovedComponent>>;
}>;
