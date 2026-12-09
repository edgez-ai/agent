export type TraceSpan = { span_id: string; parent_span_id: string | null; name: string; kind: string;
  service: string; start_time: string; end_time: string | null; duration_ms: number | null; state: string; tool: string | null };
export function spanTree(spans: TraceSpan[]): { span: TraceSpan; depth: number; detached: boolean }[] {
  const unique = new Map(spans.map(span => [span.span_id, span]));
  const visited = new Set<string>();
  const result: { span: TraceSpan; depth: number; detached: boolean }[] = [];
  const walk = (span: TraceSpan, depth: number, detached: boolean) => {
    if (visited.has(span.span_id)) return;
    visited.add(span.span_id); result.push({ span, depth, detached });
    for (const child of unique.values()) if (child.parent_span_id === span.span_id) walk(child, depth + 1, false);
  };
  for (const span of unique.values()) if (!span.parent_span_id || !unique.has(span.parent_span_id)) walk(span, 0, Boolean(span.parent_span_id));
  for (const span of unique.values()) if (!visited.has(span.span_id)) walk(span, 0, true);
  return result;
}
export function TraceWaterfall({ spans, start, duration, onSelect }: {
  spans: TraceSpan[]; start: string; duration: number | null; onSelect: (span: TraceSpan) => void;
}) {
  const origin = Date.parse(start);
  const extent = Math.max(1, duration ?? 0, ...spans.map(span => Math.max(0, Date.parse(span.end_time || span.start_time) - origin)));
  return <div className="space-y-2" aria-label="MCP request waterfall">
    <div className="grid grid-cols-[minmax(160px,1fr)_2fr] gap-3 text-xs text-muted-foreground"><span>Span / service</span><span>0 → {extent.toFixed(1)} ms</span></div>
    {spanTree(spans).map(({ span, depth, detached }) => {
      const left = Math.max(0, Math.min(100, 100 * (Date.parse(span.start_time) - origin) / extent));
      const width = Math.max(0.6, Math.min(100 - left, 100 * (span.duration_ms ?? 0) / extent));
      return <button key={span.span_id} onClick={() => onSelect(span)} className="grid w-full grid-cols-[minmax(160px,1fr)_2fr] items-center gap-3 rounded border p-2 text-left text-sm hover:bg-muted" aria-label={`Inspect span ${span.tool || span.name}`}>
        <span style={{ paddingLeft: Math.min(depth, 12) * 12 }} className="min-w-0 break-all">
          {depth > 0 ? "↳ " : ""}{span.tool || span.name}<span className="block text-xs text-muted-foreground">{span.service}{detached ? " · parent outside capture" : ""}</span>
        </span>
        <span><span className="relative block h-4 overflow-hidden rounded bg-muted">
          <span className={`absolute h-full rounded ${span.state === "error" ? "bg-red-500" : "bg-teal-600"}`} style={{ left: `${left}%`, width: `${width}%` }} />
        </span><span className="text-xs">{span.duration_ms === null ? "In progress" : `${span.duration_ms.toFixed(1)} ms`} · {span.state}</span></span>
      </button>;
    })}
  </div>;
}
