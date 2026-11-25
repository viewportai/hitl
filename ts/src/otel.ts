/** Optional OpenTelemetry: `@opentelemetry/api` when installed, a no-op otherwise. Args never become attributes. */

export interface SpanLike {
  setAttribute(key: string, value: string | number | boolean | string[]): void;
  addEvent(name: string, attrs?: Record<string, string | number | boolean>): void;
  recordError(type: string): void;
  end(): void;
}

interface OtelApi {
  trace: {
    getTracer(
      name: string,
      version?: string,
    ): {
      startSpan(
        name: string,
        options?: { attributes?: Record<string, unknown> },
      ): {
        setAttribute(k: string, v: unknown): void;
        addEvent(n: string, a?: Record<string, unknown>): void;
        setStatus(s: { code: number; message?: string }): void;
        end(): void;
      };
    };
  };
}

let api: OtelApi | null | undefined;
let loading: Promise<void> | undefined;

/** Starts loading the optional API once; spans before it resolves are no-ops. */
export function initOtel(): Promise<void> {
  if (api !== undefined) return Promise.resolve();
  loading ??= import(/* @vite-ignore */ "@opentelemetry/api" as string)
    .then((m) => {
      api = m as OtelApi;
    })
    .catch(() => {
      api = null;
    });
  return loading;
}

const NOOP: SpanLike = { setAttribute() {}, addEvent() {}, recordError() {}, end() {} };

export function startSpan(name: string, attributes: Record<string, string | number | boolean> = {}): SpanLike {
  if (!api) return NOOP;
  const s = api.trace.getTracer("viewportai.hitl", "0.1.0").startSpan(name, { attributes });
  return {
    setAttribute: (k, v) => s.setAttribute(k, v),
    addEvent: (n, a) => s.addEvent(n, a),
    recordError: (type) => {
      s.setAttribute("error.type", type);
      s.setStatus({ code: 2, message: type });
    },
    end: () => s.end(),
  };
}
