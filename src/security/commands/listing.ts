import type {
  QueryPage,
  ReadSession,
  ReadSessionEntity,
  Tag,
} from "../../index";

/**
 * What a paged security list is made of. A list pages over rows of one tag in the engine's keyset order and shows only
 * what the caller may see; the paging below makes a row the caller may not see leave no trace in the answer (D7, D-55).
 */
export type Listing<T> = Readonly<{
  /** One keyset page of the rows to examine, in a stable order. */
  fetch(limit: number, cursor?: string): Promise<QueryPage>;
  /** The page's entities, loaded together (one round trip), by id. */
  load(ids: readonly string[]): Promise<ReadonlyMap<string, ReadSessionEntity>>;
  /** Whether the caller may see the entity. A row it may not see is exactly as if it were not there. */
  visible(entity: ReadSessionEntity): Promise<boolean>;
  /** The item of a visible entity. `undefined` lists nothing for it, though it still counts as a visible row for paging. */
  item(entity: ReadSessionEntity): Promise<T | undefined>;
}>;

/**
 * One keyset page over the live entities of a tag, as a `Listing.fetch`.
 * @param session - A read session.
 * @param tag - The tag the rows carry.
 * @returns A function that reads the page of `limit` rows after `cursor`.
 */
export function pagesOf(session: ReadSession, tag: Tag) {
  return (limit: number, cursor?: string): Promise<QueryPage> => {
    const base = session.query([tag]).limit(limit);
    return (cursor ? base.after(cursor) : base).page();
  };
}

export type Collected<T> = Readonly<{ items: T[]; nextCursor?: string }>;

/** The entities of a fetched page, aligned with its rows; one that vanished meanwhile is `undefined` and counts as hidden. */
async function entitiesOf<T>(
  listing: Listing<T>,
  page: QueryPage,
): Promise<(ReadSessionEntity | undefined)[]> {
  const loaded = await listing.load(page.rows.map((row) => row.entity.id));
  return page.rows.map((row) => loaded.get(row.entity.id));
}

async function isVisible<T>(
  listing: Listing<T>,
  entity: ReadSessionEntity | undefined,
): Promise<boolean> {
  return entity !== undefined && (await listing.visible(entity));
}

/** Whether any row after `cursor` is visible: reads on in pages until one is, or the rows run out. */
async function hasVisibleAfter<T>(
  listing: Listing<T>,
  limit: number,
  cursor: string,
): Promise<boolean> {
  let probe: string | undefined = cursor;

  while (probe !== undefined) {
    const page = await listing.fetch(limit, probe);

    for (const entity of await entitiesOf(listing, page)) {
      if (await isVisible(listing, entity)) {
        return true;
      }
    }

    probe = page.hasMore ? page.nextCursor : undefined;
  }

  return false;
}

/** The cursor that resumes right after the `kept`th row of the page fetched at `from`; the rows it skips are not visible. */
async function resumeAfter<T>(
  listing: Listing<T>,
  page: QueryPage,
  from: string | undefined,
  kept: number,
): Promise<string | undefined> {
  if (kept === page.rows.length) {
    return page.hasMore ? page.nextCursor : undefined;
  }

  return (await listing.fetch(kept, from)).nextCursor;
}

/**
 * Fill one page of a list with up to `limit` visible rows, and say whether a visible row follows.
 *
 * A row the caller may not see is skipped without being counted, so a page is as full as it would be if that row did not
 * exist, and `nextCursor` is present exactly when a visible row follows (the tail is read ahead until one is found
 * or the rows run out). The answer therefore cannot tell a hidden row from a missing one, not even by a short page
 * or a cursor that leads to nothing (spec D7, D-55). The cost is the rows read, bounded by the tenant's rows.
 * @param listing - The rows and what the caller may see of them.
 * @param request - `limit` (1 to 100, already validated) and where to resume.
 * @returns The items of the visible rows, and the cursor after the last of them when more follow.
 */
export async function collectPage<T>(
  listing: Listing<T>,
  request: Readonly<{ limit: number; cursor?: string }>,
): Promise<Collected<T>> {
  const items: T[] = [];
  let seen = 0;
  let from = request.cursor;

  for (;;) {
    const page = await listing.fetch(request.limit, from);
    const entities = await entitiesOf(listing, page);
    let consumed = 0;

    for (const entity of entities) {
      consumed += 1;

      if (!entity || !(await isVisible(listing, entity))) {
        continue;
      }

      const item = await listing.item(entity);
      seen += 1;

      if (item !== undefined) {
        items.push(item);
      }

      if (seen === request.limit) {
        break;
      }
    }

    if (seen === request.limit) {
      const after = await resumeAfter(listing, page, from, consumed);
      return after !== undefined &&
        (await hasVisibleAfter(listing, request.limit, after))
        ? { items, nextCursor: after }
        : { items };
    }

    if (!page.hasMore || page.nextCursor === undefined) {
      return { items };
    }

    from = page.nextCursor;
  }
}
