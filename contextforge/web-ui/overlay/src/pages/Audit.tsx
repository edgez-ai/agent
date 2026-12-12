import { useEffect, useState } from "react";
import { api, ApiError } from "@/api/client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useRouter } from "@/router";
import { TraceWaterfall, type TraceSpan } from "@/components/audit/TraceWaterfall";

import { ConversationList, ConversationInfo, type Conversation } from "@/components/audit/ConversationList";

type Server = { id: string; name: string };
type Transaction = { trace_id: string; name: string; start_time: string; end_time: string | null;
  duration_ms: number | null; http_duration_ms: number | null; state: string; http_method: string | null;
  http_status: number | null; user_id: string | null; policy_events?: { time: string; stage: string; decision: string; rule_id: string; policy_version: string; mask_counts: Record<string, number>; model: string; model_checked?: boolean; model_digest?: string; config_revision?: number; model_mode?: string; model_category?: string; sample_truncated?: boolean; would_reject?: boolean; duration_ms: number }[]; conversation?: Conversation | null; tools: string[] };
type Cursor = { before: string; before_id: string };
type Statistics = { total_executions: number; successful_executions: number; failed_executions: number; avg_response_time: number | null };
type Page = { transactions: Transaction[]; next_cursor: Cursor | null; total_matching: number; retention_days: number; conversation?: Conversation | null; statistics: Statistics };
type Detail = { transaction: Transaction; spans: TraceSpan[]; truncated: boolean; scope: string };
const time = (value: string) => new Date(value).toLocaleString();
const ms = (value: number | null) => value === null ? "—" : `${value.toFixed(1)} ms`;
function message(error: unknown) {
  if (error instanceof ApiError && error.status === 403) return "You do not have permission to read these audit traces.";
  if (error instanceof ApiError && error.status === 404) return "This transaction is unavailable, expired or outside the selected server.";
  return "Could not load audit data. Try refreshing.";
}
const base = (server: string) => `/servers/${encodeURIComponent(server)}/transactions`;
function auditURL(server: string, trace?: string, conversation?: string, conversations?: boolean) {
  const query = new URLSearchParams({ server }); if (trace) query.set("trace", trace);
  if (conversation) query.set("conversation", conversation);
  if (conversations) query.set("view", "conversations");
  return `/app/audit?${query}`;
}
type GatewayRequest = {
  time: string;
  project: string;
  operation: string;
  status: number;
  durationMs: number;
};

export function Audit() {
  const [view, setView] = useState<"mcp" | "api">("mcp");
  return <main className="space-y-6 p-6 lg:p-8">
    <h1 className="text-2xl font-semibold">Audit</h1>
    <div className="flex flex-wrap gap-2" aria-label="Audit traffic">
      <Button variant={view === "mcp" ? "default" : "outline"} aria-pressed={view === "mcp"} onClick={() => setView("mcp")}>AI and MCP</Button>
      <Button variant={view === "api" ? "default" : "outline"} aria-pressed={view === "api"} onClick={() => setView("api")}>API</Button>
    </div>
    {view === "mcp" ? <McpAudit /> : <GatewayAudit />}
  </main>;
}

function GatewayAudit() {
  const [requests, setRequests] = useState<GatewayRequest[] | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    api.get<{ requests: GatewayRequest[] }>("/gateway-audit", undefined, controller.signal).then(result => {
      if (!controller.signal.aborted) setRequests(result.requests);
    }).catch(() => {
      if (!controller.signal.aborted) setError(true);
    });
    return () => controller.abort();
  }, []);
  return <section className="space-y-3" aria-label="API gateway audit">
    {error ? <p role="alert">Could not load API audit records.</p> :
      requests === null ? <p role="status">Loading API requests…</p> :
      requests.length === 0 ? <p>No API requests have been recorded for this organization.</p> :
      <div className="overflow-auto rounded-lg border">
        <table className="w-full text-left text-sm">
          <thead><tr>{["Time", "Project", "Operation", "Status", "Duration"].map(label =>
            <th scope="col" className="p-2" key={label}>{label}</th>)}</tr></thead>
          <tbody>{requests.map((row, index) => <tr key={`${row.time}-${index}`} className="border-t">
            <td className="p-2">{time(row.time)}</td><td className="p-2">{row.project}</td>
            <td className="p-2"><code>{row.operation}</code></td><td className="p-2">{row.status}</td>
            <td className="p-2">{row.durationMs} ms</td>
          </tr>)}</tbody>
        </table>
      </div>}
  </section>;
}

export function McpAudit() {
  const { path, navigate } = useRouter();
  const params = new URLSearchParams(path.split("?")[1] || "");
  const requested = params.get("server"); const trace = params.get("trace");
  const conversation = params.get("conversation") || undefined; const conversations = params.get("view") === "conversations";
  const [servers, setServers] = useState<Server[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    void (async () => { try {
      const data = await api.get<Server[] | { servers: Server[]; nextCursor?: string }>("/v1/virtual-servers?limit=100&include_inactive=true", undefined, controller.signal);
      if (!controller.signal.aborted) setServers(Array.isArray(data) ? data : data.servers);
    } catch (error) { if (!controller.signal.aborted) setError(message(error)); } })();
    return () => controller.abort();
  }, []);
  const server = servers?.find(item => item.id === requested) || (!requested ? servers?.[0] : undefined);
  return <section className="space-y-6" aria-label="MCP audit">
    <p className="text-sm text-muted-foreground">MCP request transactions and their captured request chain. Metadata only; bank transactions and financial contents are not displayed here.</p>
    {error && <p role="alert">{error}</p>}
    {!servers && !error && <p role="status">Loading virtual servers…</p>}
    {servers && servers.length === 0 && <p>No accessible virtual servers.</p>}
    {servers && servers.length > 0 && <label className="block text-sm">Virtual server <select aria-label="Audit virtual server" className="ml-2 max-w-full rounded border bg-background p-2" value={server?.id || ""} onChange={event => navigate(auditURL(event.target.value))}>
      {!server && <option value="">Select an accessible server</option>}
      {servers.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
    </select></label>}
    {requested && servers && !server && <p role="alert">The selected server is unavailable or outside your access.</p>}
    {server && <>
      <nav aria-label="Audit views" className="flex gap-2">
        <Button variant={!conversations && !conversation ? "default" : "outline"} onClick={() => navigate(auditURL(server.id))}>Requests</Button>
        <Button variant={conversations || conversation ? "default" : "outline"} onClick={() => navigate(auditURL(server.id, undefined, undefined, true))}>Conversations</Button>
      </nav>
      {trace ? <TraceDetail key={`${server.id}:${trace}`} server={server.id} trace={trace} back={() => navigate(auditURL(server.id, undefined, conversation))} /> :
        conversations ? <ConversationList key={server.id} server={server.id} select={id => navigate(auditURL(server.id, undefined, id))} /> :
        <TransactionList key={`${server.id}:${conversation || "all"}`} server={server.id} conversation={conversation} select={id => navigate(auditURL(server.id, id, conversation))} openConversation={id => navigate(auditURL(server.id, undefined, id))} />}
    </>}
  </section>;
}
function TransactionList({ server, conversation, select, openConversation }: { server: string; conversation?: string; select: (id: string) => void; openConversation: (id: string) => void }) {
  const [days, setDays] = useState(1); const [state, setState] = useState("");
  const [draft, setDraft] = useState(""); const [query, setQuery] = useState(""); const [version, setVersion] = useState(0);
  const [page, setPage] = useState<Page | null>(null); const [loading, setLoading] = useState(false); const [error, setError] = useState<string | null>(null);
  const url = (cursor?: Cursor) => {
    const p = new URLSearchParams({ days: String(days), limit: "50" });
    if (conversation) p.set("conversation", conversation);
    if (query) p.set("q", query); if (state) p.set("state", state);
    if (cursor) { p.set("before", cursor.before); p.set("before_id", cursor.before_id); }
    return `${base(server)}?${p}`;
  };
  useEffect(() => {
    const controller = new AbortController(); setLoading(true); setError(null); setPage(null);
    void (async () => { try {
      const data = await api.get<Page>(url(), undefined, controller.signal); if (!controller.signal.aborted) setPage(data);
    } catch (error) { if (!controller.signal.aborted) setError(message(error)); }
    finally { if (!controller.signal.aborted) setLoading(false); } })();
    return () => controller.abort();
  }, [server, conversation, days, state, query, version]);
  async function older() {
    if (!page?.next_cursor) return; setLoading(true); setError(null);
    try { const data = await api.get<Page>(url(page.next_cursor));
      setPage(old => old ? { ...data, transactions: [...old.transactions, ...data.transactions.filter(row => !old.transactions.some(item => item.trace_id === row.trace_id))] } : data);
    } catch (error) { setError(message(error)); } finally { setLoading(false); }
  }
  const stats = page?.statistics;
  return <section className="space-y-5" aria-label="MCP transaction list">
    {stats && <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {[["Retained executions", stats.total_executions], ["Success rate", stats.total_executions ? `${(100 * stats.successful_executions / stats.total_executions).toFixed(1)}%` : "—"],
        ["Failed executions", stats.failed_executions], ["Average latency", ms(stats.avg_response_time === null ? null : stats.avg_response_time * 1000)]].map(([label, value]) =>
        <div key={label} className="rounded border p-4"><div className="text-xs text-muted-foreground">{label}</div><div className="mt-1 text-xl font-semibold">{value}</div></div>)}
    </div>}
    {page?.conversation && <ConversationInfo conversation={page.conversation} />}
    <h2 className="text-lg font-semibold">MCP transactions</h2>
    <form className="flex flex-wrap items-end gap-3" onSubmit={event => { event.preventDefault(); setQuery(draft.trim()); setVersion(v => v + 1); }}>
      <label className="text-sm">Period <select aria-label="Transaction period" disabled={loading} value={days} className="ml-2 rounded border bg-background p-2" onChange={event => setDays(Number(event.target.value))}>
        <option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option></select></label>
      <label className="text-sm">Outcome <select aria-label="Transaction outcome" disabled={loading} value={state} className="ml-2 rounded border bg-background p-2" onChange={event => setState(event.target.value)}>
        <option value="">All</option><option value="ok">Successful</option><option value="error">Failed</option><option value="running">In progress</option><option value="cancelled">Cancelled</option></select></label>
      <Input aria-label="Trace ID or tool" placeholder="Trace ID or tool" value={draft} maxLength={100} onChange={event => setDraft(event.target.value)} className="w-64" />
      <Button type="submit" variant="outline" disabled={loading}>Search</Button>
      <Button type="button" variant="outline" disabled={loading} onClick={() => setVersion(v => v + 1)}>Refresh transactions</Button>
    </form>
    {error && <p role="alert" className="text-destructive">{error}</p>}
    {loading && !page && <p role="status">Loading transactions…</p>}
    {page && <>
      <p className="text-xs text-muted-foreground">Showing {page.transactions.length} of {page.total_matching} matching requests. Filters apply to traces; statistic cards cover retained execution history and update after the metrics buffer flushes.</p>
      {page.transactions.length === 0 ? <p>No traced MCP requests in this period. New request chains appear after tracing is enabled; earlier execution totals remain above.</p> :
      <div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead><tr>{["Started", "Operation", "Outcome", "Chain latency", ...(conversation ? [] : ["User ID", "Conversation"]), "Trace"].map(label => <th className="border-b p-2" key={label}>{label}</th>)}</tr></thead>
        <tbody>{page.transactions.map(row => <tr key={row.trace_id}><td className="border-b p-2 whitespace-nowrap">{time(row.start_time)}</td>
          <td className="border-b p-2 break-all">{row.tools.join(", ") || "MCP protocol request"}</td><td className="border-b p-2">{row.state}</td><td className="border-b p-2 whitespace-nowrap">{ms(row.duration_ms)}</td>
          {!conversation && <><td className="border-b p-2 break-all">{row.user_id || "Not recorded"}</td><td className="border-b p-2">{row.conversation ? <Button variant="link" aria-label={`Open conversation ${row.conversation.session_id}`} onClick={() => openConversation(row.conversation!.id)}><span className="max-w-36 truncate">{row.conversation.session_id}</span></Button> : "Ungrouped"}</td></>}<td className="border-b p-2"><Button variant="link" onClick={() => select(row.trace_id)} aria-label={`Open trace ${row.trace_id}`}><code className="max-w-40 truncate">{row.trace_id}</code></Button></td></tr>)}</tbody>
      </table></div>}
      {page.next_cursor && <Button variant="outline" disabled={loading} onClick={older}>Load older transactions</Button>}
      <p className="text-xs text-muted-foreground">Trace retention: {page.retention_days} days. Only captured gateway request, tool and upstream client spans are shown. Individual ERP users and cloud/Agent/ERP internals are not attributed by this gateway capture.</p>
    </>}
  </section>;
}
function TraceDetail({ server, trace, back }: { server: string; trace: string; back: () => void }) {
  const { navigate } = useRouter();
  const [data, setData] = useState<Detail | null>(null); const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<TraceSpan | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    void (async () => { try {
      const result = await api.get<Detail>(`${base(server)}/${encodeURIComponent(trace)}`, undefined, controller.signal);
      if (!controller.signal.aborted) { setData(result); setSelected(result.spans[0] || null); }
    } catch (error) { if (!controller.signal.aborted) setError(message(error)); } })();
    return () => controller.abort();
  }, [server, trace]);
  return <section className="space-y-5" aria-label="MCP trace detail">
    <Button variant="outline" onClick={back}>Back to transactions</Button>
    <h2 className="text-lg font-semibold">Request chain</h2><p className="break-all font-mono text-sm">Trace ID: {trace}</p>
    {error && <p role="alert" className="text-destructive">{error}</p>}
    {!data && !error && <p role="status">Loading request chain…</p>}
    {data && <>
      {data.transaction.conversation && <ConversationInfo conversation={data.transaction.conversation} />}
      <p>{data.transaction.state} · {ms(data.transaction.duration_ms)} captured chain · HTTP {data.transaction.http_status ?? "—"}{!data.transaction.conversation && <> · User ID: {data.transaction.user_id || "Not recorded"}</>}</p>
      <p className="text-xs text-muted-foreground">Streaming HTTP spans can finish before tool spans; chain latency includes captured children. The trace contains metadata only. Select a span to inspect its identifiers and timing.</p>
      <p className="text-xs text-muted-foreground">User ID identifies the authenticated ContextForge account. Connections sharing one gateway credential have the same ID; it does not identify the individual ERP grant owner.</p>
      {data.transaction.policy_events && data.transaction.policy_events.length > 0 && <section aria-label="Finance policy decisions" className="space-y-3 rounded border p-4">
        <h3 className="font-semibold">Finance policy decisions</h3>
        <button className="underline" onClick={() => navigate("/app/plugins?search=EdgeZFinancePolicy")}>Configure finance policy</button>
        <p className="text-xs text-muted-foreground">Rules, outcomes and masking occurrence counts only. No sensitive values, model prompts or model prose are stored.</p>
        <div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead><tr>{["Stage", "Decision", "Rule / version", "Masked values", "Model assessment", "Configuration", "Model", "Policy time"].map(label => <th className="border-b p-2" key={label}>{label}</th>)}</tr></thead>
          <tbody>{data.transaction.policy_events.map((event, index) => <tr key={index}>
            <td className="border-b p-2">{event.stage}</td><td className="border-b p-2">{event.decision}</td>
            <td className="border-b p-2">{event.rule_id} · {event.policy_version}</td><td className="border-b p-2">{Object.entries(event.mask_counts).map(([kind, count]) => `${kind}: ${count}`).join(", ") || "None"}</td>
            <td className="border-b p-2">{event.model_category === "sensitive" ? "Possible unmasked sensitive data (model assessment)" : event.model_category === "policy_bypass" ? "Possible policy bypass (model assessment)" : event.model_category === "none" ? "No model concern" : event.rule_id === "model_rejected" ? "Legacy event: model category was not recorded" : "No model assessment recorded"}{event.would_reject && <span> · Observed rejection; masked response allowed</span>}{event.sample_truncated && <span> · Partial sample</span>}</td>
            <td className="border-b p-2">{event.config_revision === undefined ? "Legacy" : `Revision ${event.config_revision}`} · {event.model_mode || "Not recorded"}</td>
            <td className="border-b p-2">{event.model_checked === false ? "No model decision" : event.model}</td><td className="border-b p-2">{ms(event.duration_ms)}</td>
          </tr>)}</tbody></table></div>
      </section>}
      {data.truncated && <p role="status">Partial trace: showing the first 500 spans.</p>}
      <div className="grid gap-6 xl:grid-cols-[minmax(0,2fr)_minmax(250px,1fr)]">
        <TraceWaterfall spans={data.spans} start={data.transaction.start_time} duration={data.transaction.duration_ms} onSelect={setSelected} />
        {selected && <aside className="space-y-3 rounded border p-4 text-sm" aria-label="Span details">
          <h3 className="font-semibold">{selected.tool || selected.name}</h3>
          <dl className="space-y-2">{[["Service", selected.service], ["Kind", selected.kind], ["Status", selected.state], ["Span ID", selected.span_id],
            ["Parent span ID", selected.parent_span_id || "Root"], ["Started", time(selected.start_time)], ["Duration", ms(selected.duration_ms)]].map(([label, value]) =>
            <div key={label}><dt className="text-xs text-muted-foreground">{label}</dt><dd className="break-all">{value}</dd></div>)}</dl>
        </aside>}
      </div>
      <p className="text-xs text-muted-foreground">{data.scope}</p>
    </>}
  </section>;
}
