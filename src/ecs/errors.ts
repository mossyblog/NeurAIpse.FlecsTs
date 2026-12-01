/** Stable policy error, carrying a machine-readable code and optional message or trace reason. */
export class AccessError extends Error {
  readonly traceReason?: "conflict";

  /**
   * Create a stable policy error.
   * @param code - Machine-readable failure code.
   * @param traceReasonOrMessage - Optional trace reason (`"conflict"`) or human-readable message.
   * @param message - Optional human-readable message when a trace reason is supplied.
   */
  constructor(
    readonly code: string,
    traceReasonOrMessage?: "conflict" | string,
    message?: string,
  ) {
    const isTraceReason = traceReasonOrMessage === "conflict";
    super(isTraceReason ? (message ?? code) : (traceReasonOrMessage ?? code));
    this.name = "AccessError";

    if (isTraceReason) {
      this.traceReason = "conflict";
    }
  }
}

/** Restart a command whose dependent entity scope changed during locking. */
export class RetryCommand extends Error {
  constructor(message?: string) {
    super(message);
    this.name = "RetryCommand";
  }
}

/**
 * Retryable persistence conflict, independent of the underlying database.
 *
 * `transient` says whether repeating the same command can succeed once the competing writer
 * finishes. Every conflict raised today is transient; a non-transient conflict is reserved
 * for a state that retrying cannot change.
 */
export class StorageConflict extends Error {
  readonly transient: boolean;
  /** Short diagnostic describing the lost race; never shown to HTTP clients. */
  readonly detail?: string;

  /**
   * Create a storage conflict.
   * @param cause - Underlying driver error, when a driver raised the conflict.
   * @param options - Conflict classification (`transient` defaults to true) and an optional `detail` describing a race the engine detected itself.
   */
  constructor(
    cause?: unknown,
    options?: Readonly<{ transient?: boolean; detail?: string }>,
  ) {
    super("concurrent storage change", { cause });
    this.name = "StorageConflict";
    this.transient = options?.transient ?? true;

    if (options?.detail !== undefined) {
      this.detail = options.detail;
    }
  }

  /**
   * Create a transient conflict for a race the engine detected itself.
   * @param detail - Short diagnostic describing the lost race.
   * @returns A transient StorageConflict carrying the detail and no cause.
   */
  static race(detail: string): StorageConflict {
    return new StorageConflict(undefined, { transient: true, detail });
  }
}

/** The requested path belongs to another entity in the chosen scope. */
export class EntityPathConflictError extends Error {
  constructor() {
    super("entity path already defined");
    this.name = "EntityPathConflictError";
  }
}

/** A caller-supplied value, name, path, option or target is not acceptable. */
export class ValidationError extends Error {
  /**
   * Create a validation error.
   * @param message - Human-readable reason; never shown to HTTP clients.
   * @param options - Standard error options such as `cause`.
   */
  constructor(message?: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "ValidationError";
  }
}

/** A programmer error: the engine, a slice or storage was used in a way that cannot be correct. */
export class InvariantError extends Error {
  /**
   * Create an invariant error.
   * @param message - Human-readable description of the violated invariant.
   * @param options - Standard error options such as `cause`.
   */
  constructor(message?: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "InvariantError";
  }
}
