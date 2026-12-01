export type TraceIdentity = Readonly<{ traceId: string; spanId: string }>;

function hex(bytes: number) {
  return [...crypto.getRandomValues(new Uint8Array(bytes))]
    .map((value) => value.toString(16).padStart(2, "0"))
    .join("");
}

export function traceIdentity(traceId?: string): TraceIdentity {
  return { traceId: traceId ?? hex(16), spanId: hex(8) };
}

export function traceHeader(identity: TraceIdentity) {
  return `00-${identity.traceId}-${identity.spanId}-01`;
}

export function parseTraceHeader(
  raw: string | null,
): TraceIdentity | undefined {
  const match = /^00-([a-f0-9]{32})-([a-f0-9]{16})-[a-f0-9]{2}$/.exec(
    raw ?? "",
  );
  const traceId = match?.[1];
  const spanId = match?.[2];
  return traceId &&
    spanId &&
    /[1-9a-f]/.test(traceId) &&
    /[1-9a-f]/.test(spanId)
    ? { traceId, spanId }
    : undefined;
}

export type ClientTiming = Readonly<{
  traceId: string;
  operation:
    | "get"
    | "post"
    | "watch.snapshot"
    | "watch.reconnect"
    | "watch.delta";
  outcome: "success" | "failure" | "timeout" | "aborted";
  elapsedMs: number;
  clockUncertaintyMs?: number;
}>;
