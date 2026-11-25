/**
 * Optional OpenTelemetry (DESIGN 9.3): `@opentelemetry/api` when installed, a no-op otherwise. Never installs an SDK.
 * Span names `viewport.hitl.gate` and `viewport.hitl.approval.wait`. Args are never attributes.
 */

type Attrs = Record<string, string | number | boolean | string[]>;

export interface SpanLike {
  setAttribute(key: string, value: string | number | boolean | string[]): void;
  addEvent(name: string, attrs?: Record<string, string | number | boolean>): void;
  recordError(type: string): void;
  /** W3C traceparent of this span, to store on an approval across a suspend. */
  traceparent(): string | undefined;
  /** Link to the span that asked originally (resume after a suspend). */
  link(traceparent: string): void;
  end(): void;
}

interface OtelSpan {
  setAttribute(k: string, v: unknown): void;
  addEvent(n: string, a?: Record<string, unknown>): void;
  setStatus(s: { code: number; message?: string }): void;
  spanContext(): { traceId: string; spanId: string; traceFlags: number };
  addLink?(link: { context: { traceId: string; spanId: string; traceFlags: number; isRemote?: boolean } }): void;
  end(): void;
}
interface OtelApi {
  trace: {
    getTracer(
      name: string,
      version?: string,
    ): { startSpan(name: string, options?: { attributes?: Attrs }, ctx?: unknown): OtelSpan };
    setSpan(ctx: unknown, span: OtelSpan): unknown;
  };
  context: { active(): unknown; with<T>(ctx: unknown, fn: () => T): T };
}

let api: OtelApi | null | undefined;
let loading: Promise<void> | undefined;

/** Starts loading the optional API once; spans before it resolves are no-ops. */
export function initOtel(): Promise<void> {
  if (api !== undefined) return Promise.resolve();
  loading ??= import(/* @vite-ignore */ "@opentelemetry/api" as string)
    .then((m) => {
      api = ((m as { default?: OtelApi }).default ?? m) as OtelApi;
    })
    .catch(() => {
      api = null;
    });
  return loading;
}

const NOOP: SpanLike = {
  setAttribute() {},
  addEvent() {},
  recordError() {},
  traceparent: () => undefined,
  link() {},
  end() {},
};

const raw = new WeakMap<SpanLike, OtelSpan>();

export function startSpan(name: string, attributes: Attrs = {}): SpanLike {
  if (!api) return NOOP;
  const s = api.trace.getTracer("viewportai.hitl", "0.1.0").startSpan(name, { attributes });
  const handle: SpanLike = {
    setAttribute: (k, v) => s.setAttribute(k, v),
    addEvent: (n, a) => s.addEvent(n, a),
    recordError: (type) => {
      s.setAttribute("error.type", type);
      s.setStatus({ code: 2, message: type });
    },
    traceparent: () => {
      const c = s.spanContext();
      return `00-${c.traceId}-${c.spanId}-${c.traceFlags.toString(16).padStart(2, "0")}`;
    },
    link: (tp) => {
      const m = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/.exec(tp);
      if (m)
        s.addLink?.({
          context: {
            traceId: m[1] as string,
            spanId: m[2] as string,
            traceFlags: Number.parseInt(m[3] as string, 16),
            isRemote: true,
          },
        });
    },
    end: () => s.end(),
  };
  raw.set(handle, s);
  return handle;
}

/** Run `fn` with `span` active, so spans started inside (the wait span) become its children. */
export function withSpan<T>(span: SpanLike, fn: () => T): T {
  const s = raw.get(span);
  if (!api || !s) return fn();
  return api.context.with(api.trace.setSpan(api.context.active(), s), fn);
}
