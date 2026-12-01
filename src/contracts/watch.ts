import { z } from "zod";

export const watchCursorSchema = z.string().uuid();
export const watchReplayWindow = 1024;

export function watchEventSchema<T extends z.ZodType>(value: T) {
  const data = { cursor: watchCursorSchema, value };
  return z.discriminatedUnion("type", [
    z.object({ type: z.literal("snapshot"), ...data }).strict(),
    z
      .object({
        type: z.literal("delta"),
        ...data,
        removed: z.literal(true).optional(),
      })
      .strict(),
    z
      .object({ type: z.literal("caughtUp"), cursor: watchCursorSchema })
      .strict(),
    z.object({ type: z.literal("revoked") }).strict(),
    z.object({ type: z.literal("closed"), code: z.string().min(1) }).strict(),
  ]);
}
