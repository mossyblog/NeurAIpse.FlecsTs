/**
 * Read the first `count` events of a Server-Sent Events response, then close it. A watch route
 * never ends on its own, so a test reads exactly what it expects and cancels.
 * @param response - A streaming response (`world.http(...)` on a watch route).
 * @param count - How many events to read; fewer come back when the stream ends or `timeoutMs` passes first.
 * @param timeoutMs - How long to wait for the events.
 * @returns Each event's parsed `data`, in order (comment lines such as keepalives are skipped).
 */
export async function readEvents(
  response: Response,
  count: number,
  timeoutMs = 2_000,
): Promise<unknown[]> {
  const reader = response.body?.getReader();

  if (!reader) {
    return [];
  }

  const found: unknown[] = [];
  const decoder = new TextDecoder();
  const timer = setTimeout(() => void reader.cancel(), timeoutMs);
  let buffer = "";

  try {
    while (found.length < count) {
      const { done, value } = await reader.read();

      if (done) {
        break;
      }

      buffer += decoder.decode(value, { stream: true });

      for (
        let end = buffer.indexOf("\n\n");
        end >= 0 && found.length < count;
        end = buffer.indexOf("\n\n")
      ) {
        const frame = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        const data = frame
          .split("\n")
          .filter((line) => line.startsWith("data: "))
          .map((line) => line.slice(6))
          .join("\n");

        if (data) {
          found.push(JSON.parse(data) as unknown);
        }
      }
    }
  } finally {
    clearTimeout(timer);
    await reader.cancel().catch(() => undefined);
  }

  return found;
}
