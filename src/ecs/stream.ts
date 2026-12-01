import { StorageConflict } from "./errors";

/** Durable positions stay strings so large counters retain their full precision. */
export type StreamPosition = Readonly<{ position: string; visibility: string }>;
export type JournalState = Readonly<{
  head: StreamPosition;
  resumable: boolean;
  records: readonly Readonly<{
    position: string;
    previous?: unknown;
    value: unknown;
  }>[];
}>;

export interface StreamJournal {
  bumpStreamVisibility(): Promise<void>;
  readStreamHead(view?: string): Promise<StreamPosition>;
  publishView(view: string, value: unknown): Promise<void>;
  readJournal(view: string, cursor?: string): Promise<JournalState>;
  issueStreamCursor(view: string, position: StreamPosition): Promise<string>;
}

/**
 * A delta with `removed` withdraws the row from the caller's view (ecs.md
 * "Streaming selected reads"). Its `value` is the feature-defined removal.
 */
export type StreamEvent<T> =
  | { type: "snapshot"; cursor: string; value: T }
  | { type: "delta"; cursor: string; value: T; removed?: true }
  | { type: "caughtUp"; cursor: string }
  | { type: "revoked" };

export type StreamPage<T> = Readonly<{
  events: readonly StreamEvent<T>[];
  resume?: string;
}>;

/** Retries after the first attempt before a cursor conflict is surfaced. */
export const streamPageRetries = 4;

/** Cursor issuance can contend with another watcher for the same actor and view. */
export async function retryStreamPage<T>(read: () => Promise<T>): Promise<T> {
  for (let retry = 0; ; retry++) {
    try {
      return await read();
    } catch (error) {
      if (!(error instanceof StorageConflict) || retry === streamPageRetries) {
        throw error;
      }

      // Jitter so contending watchers do not retry in lockstep.
      await new Promise((resolve) =>
        setTimeout(resolve, Math.random() * 10 * (retry + 1)),
      );
    }
  }
}
