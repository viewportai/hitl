/** A plain JSON object (not an array, not null). */
export const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" &&
  v !== null &&
  !Array.isArray(v) &&
  (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);

/**
 * Wait `ms` on `clock`, so a fake clock fires timeouts with no real waiting. Uses `clock.sleep` (core's v1 Clock)
 * when present, else a real timer. Rejects with `signal.reason` when aborted, also when already aborted.
 */
export function sleepOn(clock: object | undefined, ms: number, signal?: AbortSignal): Promise<void> {
  const sleep = (clock as { sleep?: unknown } | undefined)?.sleep;
  if (typeof sleep === "function")
    return (sleep as (ms: number, signal?: AbortSignal) => Promise<void>).call(clock, ms, signal);
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const onAbort = () => {
      clearTimeout(t);
      reject(signal?.reason);
    };
    const t = setTimeout(
      () => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      },
      Math.max(0, ms),
    );
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
