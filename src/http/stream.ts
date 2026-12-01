import { AccessError } from "../ecs/errors";
import type { StreamEvent } from "../ecs/stream";

type Page<T> = Readonly<{
  events: readonly StreamEvent<T>[];
  resume?: string;
  expiresAt?: number;
}>;

function wait(milliseconds: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.resolve();
  }

  return new Promise((resolve) => {
    const complete = () => {
      clearTimeout(timer);
      signal.removeEventListener("abort", complete);
      resolve();
    };

    const timer = setTimeout(complete, milliseconds);
    signal.addEventListener("abort", complete, { once: true });
  });
}

type ClosedEvent = Readonly<{ type: "closed"; code: string }>;

// Only a lost session or tenant membership means the caller's access ended;
// `forbidden` is a single lost permission and must not end the tenant session.
const revokingCodes: ReadonlySet<string> = new Set([
  "unauthenticated",
  "membership_revoked",
]);

function encodeEvent(event: StreamEvent<unknown> | ClosedEvent): string {
  const id = "cursor" in event ? `id: ${event.cursor}\n` : "";
  return `${id}event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
}

export type StreamResponseOptions = Readonly<{
  maxInterval?: number;
  maxDurationMs?: number;
}>;

/**
 * One response's stream state: the page waiting to be sent, the resume cursor, the access expiry
 * and the backoff between rechecks. `pull` is the `ReadableStream` source.
 */
class StreamPump<T> {
  readonly #signal: AbortSignal;
  readonly #cancellation = new AbortController();
  readonly #read: (cursor?: string) => Promise<Page<T>>;
  readonly #encoder = new TextEncoder();
  readonly #baseInterval: number;
  readonly #maxInterval: number;
  readonly #deadline: number | undefined;
  #page: Page<T> | undefined;
  #cancelledByReader = false;
  #cursor: string | undefined;
  #expiresAt: number | undefined;
  #currentInterval: number;

  constructor(
    signal: AbortSignal,
    initial: Page<T>,
    read: (cursor?: string) => Promise<Page<T>>,
    recheckInterval: number,
    options?: StreamResponseOptions,
  ) {
    this.#signal = signal;
    this.#read = read;
    this.#page = initial;
    this.#expiresAt = initial.expiresAt;

    if (signal.aborted) {
      this.#abort();
    }

    signal.addEventListener("abort", this.#abort, { once: true });

    this.#baseInterval = Math.min(30_000, Math.max(1, recheckInterval));
    this.#maxInterval = Math.min(
      30_000,
      Math.max(
        this.#baseInterval,
        options?.maxInterval ?? Math.min(5_000, this.#baseInterval * 5),
      ),
    );
    const maxDurationMs =
      options?.maxDurationMs ?? (process.env.VERCEL ? 50_000 : undefined);
    this.#deadline =
      maxDurationMs !== undefined ? Date.now() + maxDurationMs : undefined;
    this.#currentInterval = this.#baseInterval;
  }

  readonly #abort = () => this.#cancellation.abort();

  #end() {
    this.#abort();
    this.#signal.removeEventListener("abort", this.#abort);
  }

  /** Wait out the recheck interval (or the access expiry) and read the next page. */
  async #awaitPage(
    controller: ReadableStreamDefaultController<Uint8Array>,
  ): Promise<"closed" | "ready"> {
    const aborted = this.#cancellation.signal;
    const now = Date.now();
    const remainingDeadline =
      this.#deadline !== undefined ? this.#deadline - now : undefined;
    const remainingExpiry =
      this.#expiresAt !== undefined ? this.#expiresAt - now : undefined;

    if (
      remainingDeadline !== undefined &&
      remainingDeadline <= 0 &&
      (remainingExpiry === undefined || remainingExpiry > 0)
    ) {
      controller.close();
      this.#end();
      return "closed";
    }

    if (
      remainingExpiry !== undefined &&
      remainingExpiry <= this.#currentInterval &&
      (remainingDeadline === undefined || remainingExpiry <= remainingDeadline)
    ) {
      while (
        !aborted.aborted &&
        this.#expiresAt !== undefined &&
        Date.now() < this.#expiresAt
      ) {
        await wait(Math.max(1, this.#expiresAt - Date.now()), aborted);
      }

      return "ready";
    }

    const budget = Math.min(
      this.#currentInterval,
      remainingDeadline ?? Number.POSITIVE_INFINITY,
      remainingExpiry ?? Number.POSITIVE_INFINITY,
    );
    await wait(Math.max(1, budget), aborted);
    const afterWait = Date.now();

    if (
      !aborted.aborted &&
      (this.#expiresAt === undefined || this.#expiresAt > afterWait)
    ) {
      if (this.#deadline !== undefined && afterWait >= this.#deadline) {
        controller.close();
        this.#end();
        return "closed";
      }

      this.#page = await this.#read(this.#cursor);
      this.#expiresAt = this.#page.expiresAt ?? this.#expiresAt;
    }

    return "ready";
  }

  /** Send the page, or `revoked` once access has expired, and move the cursor past it. */
  #send(controller: ReadableStreamDefaultController<Uint8Array>): void {
    const events =
      this.#expiresAt !== undefined && this.#expiresAt <= Date.now()
        ? [{ type: "revoked" } as const]
        : (this.#page?.events ?? []);

    this.#currentInterval = events.length
      ? this.#baseInterval
      : Math.min(this.#maxInterval, this.#currentInterval * 2);

    for (const event of events) {
      if ("cursor" in event) {
        this.#cursor = event.cursor;
      }
    }

    this.#cursor = this.#page?.resume ?? this.#cursor;
    this.#page = undefined;

    controller.enqueue(
      this.#encoder.encode(
        events.length ? events.map(encodeEvent).join("") : ": keepalive\n\n",
      ),
    );

    if (events.some((event) => event.type === "revoked")) {
      controller.close();
      this.#end();
    }
  }

  /** End the stream for a failure: quietly when it was cancelled, as an event for an access error. */
  #fail(
    controller: ReadableStreamDefaultController<Uint8Array>,
    error: unknown,
  ): void {
    if (this.#cancellation.signal.aborted) {
      if (!this.#cancelledByReader) {
        controller.close();
      }

      this.#end();
      return;
    }

    if (error instanceof AccessError) {
      if (
        error.code === "identity_unavailable" ||
        error.code === "identity_bad_response"
      ) {
        controller.close();
        this.#end();
        return;
      }

      controller.enqueue(
        this.#encoder.encode(
          encodeEvent(
            revokingCodes.has(error.code)
              ? { type: "revoked" }
              : { type: "closed", code: error.code },
          ),
        ),
      );
      controller.close();
    } else {
      controller.error(error);
    }

    this.#end();
  }

  async pull(
    controller: ReadableStreamDefaultController<Uint8Array>,
  ): Promise<void> {
    try {
      if (
        !this.#page &&
        !this.#cancellation.signal.aborted &&
        (await this.#awaitPage(controller)) === "closed"
      ) {
        return;
      }

      if (this.#cancellation.signal.aborted) {
        controller.close();
        this.#end();
        return;
      }

      this.#send(controller);
    } catch (error) {
      this.#fail(controller, error);
    }
  }

  cancel(): void {
    this.#cancelledByReader = true;
    this.#end();
  }
}

export function streamResponse<T>(
  signal: AbortSignal,
  initial: Page<T>,
  read: (cursor?: string) => Promise<Page<T>>,
  recheckInterval = 1000,
  options?: StreamResponseOptions,
): Response {
  const pump = new StreamPump(signal, initial, read, recheckInterval, options);
  const body = new ReadableStream<Uint8Array>({
    pull: (controller) => pump.pull(controller),
    cancel: () => pump.cancel(),
  });

  return new Response(body, {
    headers: {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "private, no-store",
      "x-accel-buffering": "no",
    },
  });
}
