import { isDeepStrictEqual } from "node:util";
import type { VerifiedTenantContext } from "../contracts/context";
import { entityIdSchema } from "../contracts/context";
import { createAuthorizedReadQuery } from "./authorize-read";
import { InvariantError } from "./errors";
import { createQuery, Wildcard } from "./query";
import type { QueryId } from "./query";
import type { ReadTransaction } from "./read-transaction";
import type { Registry } from "./registry";
import type { PolicyStorage, StorageTransaction } from "./storage";
import { retryStreamPage } from "./stream";
import type { StreamEvent, StreamPage } from "./stream";
import type { ScopedRead } from "./runtime-scopes";

export type StreamReadOptions<T> = {
  permission: string;
  feature: string;
  view: string;
  cursor?: string;
  caughtUp: boolean;
  snapshot: (tx: ReadTransaction) => Promise<T>;
  project: (tx: ReadTransaction, value: unknown) => Promise<T | undefined>;
  removal?: (previous: T) => T;
};

/** The stream journal a storage transaction declared, or a hard error when it declared none. */
function requireJournal(raw: StorageTransaction) {
  const journal = raw.capabilities.streamJournal;

  if (!journal) {
    throw new InvariantError("stream journal unavailable");
  }

  return journal;
}

async function projectJournalEvents<T>(
  tx: ReadTransaction,
  log: ReturnType<typeof requireJournal>,
  journal: Awaited<
    ReturnType<ReturnType<typeof requireJournal>["readJournal"]>
  >,
  options: StreamReadOptions<T>,
): Promise<StreamEvent<T>[]> {
  const events: StreamEvent<T>[] = [];

  for (const record of journal.records) {
    const value = await options.project(tx, record.value);
    const previous =
      record.previous === undefined || record.previous === null
        ? undefined
        : await options.project(tx, record.previous);

    if (value === undefined && previous !== undefined) {
      const cursor = await log.issueStreamCursor(options.view, {
        visibility: journal.head.visibility,
        position: record.position,
      });
      events.push({
        type: "delta",
        cursor,
        value: options.removal ? options.removal(previous) : previous,
        removed: true,
      });
    } else if (value !== undefined && !isDeepStrictEqual(value, previous)) {
      const cursor = await log.issueStreamCursor(options.view, {
        visibility: journal.head.visibility,
        position: record.position,
      });
      events.push({ type: "delta", cursor, value });
    }
  }

  return events;
}

/**
 * Read one page of a protected stream: a snapshot when the cursor cannot resume, otherwise the
 * journal records after it, each projected for the caller.
 */
export function readStreamPage<T>(
  storage: PolicyStorage,
  scopedRead: ScopedRead,
  context: VerifiedTenantContext,
  options: StreamReadOptions<T>,
): Promise<StreamPage<T>> {
  return retryStreamPage(() =>
    storage.featureRead(
      context,
      options.permission,
      options.feature,
      (raw) =>
        scopedRead(context, raw, async (tx) => {
          const log = requireJournal(raw);
          const journal = await log.readJournal(options.view, options.cursor);

          if (!journal.resumable) {
            const snapshot = await options.snapshot(tx);
            const cursor = await log.issueStreamCursor(
              options.view,
              journal.head,
            );
            return {
              events: [{ type: "snapshot", cursor, value: snapshot }],
              resume: cursor,
            };
          }

          if (!journal.records.length && !options.caughtUp) {
            return { events: [], resume: options.cursor };
          }

          const events = await projectJournalEvents(tx, log, journal, options);
          let resume = options.cursor;

          if (options.caughtUp || journal.records.length) {
            resume = await log.issueStreamCursor(options.view, journal.head);

            if (options.caughtUp || events.length) {
              events.push({ type: "caughtUp", cursor: resume });
            }
          }

          return { events, resume };
        }),
      { readOnly: false },
    ),
  );
}

/** Validate a read query's policy and terms, then bind it to the feature read that serves it. */
export function authorizedReadQuery(
  registry: Registry,
  storage: PolicyStorage,
  scopedRead: ScopedRead,
  sealReadRegistrations: () => void,
  options: {
    permission: string;
    feature: string;
    terms?: readonly QueryId[];
  },
) {
  if (!options.permission.trim() || !options.feature.trim()) {
    throw new InvariantError("read policy is required");
  }

  const { permission, feature } = options;

  for (const term of options.terms ?? []) {
    const definition = term.kind === "pair" ? term.definition : term;
    registry.assert(definition, definition.kind);

    if (
      term.kind === "pair" &&
      term.target !== Wildcard &&
      typeof term.target !== "string"
    ) {
      throw new InvariantError(
        "read query cannot capture a transaction handle",
      );
    }
  }

  const terms = options.terms?.map((term) =>
    term.kind === "pair"
      ? Object.freeze({
          kind: "pair" as const,
          definition: term.definition,
          target:
            term.target === Wildcard
              ? term.target
              : entityIdSchema.parse(term.target),
        })
      : term,
  );
  const query = createQuery(registry, terms);
  return createAuthorizedReadQuery(query, permission, (context, work) => {
    sealReadRegistrations();
    return storage.featureRead(context, permission, feature, (raw) =>
      scopedRead(context, raw, work),
    );
  });
}
