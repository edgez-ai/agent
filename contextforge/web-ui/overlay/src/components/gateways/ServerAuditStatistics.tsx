import { useEffect, useState } from "react";
import { api, ApiError } from "@/api/client";
import { Button } from "@/components/ui/button";

type AuditEvent = { id: string; timestamp: string; action: string; tool: string | null;
  actor: string; outcome: string; duration_ms: number | null };
type Cursor = { before: string; before_id: string };
type Summary = { total_executions: number; successful_executions: number;
  failed_executions: number; avg_response_time: number | null; last_execution_time: string | null };
type Result = { statistics: Summary; events: AuditEvent[]; next_cursor: Cursor | null;
  audit_enabled: boolean; audit_retention_days: number };
const duration = (value: number | null) => value === null ? "—" : `${value.toFixed(1)} ms`;
const timestamp = (value: string | null) => value ? new Date(value).toLocaleString() : "—";
function errorMessage(error: unknown) {
  if (error instanceof ApiError && error.status === 403) return "You do not have permission to view this server’s audit and statistics.";
  return "Could not load audit and statistics. Try refreshing.";
}
function path(serverId: string, days: number, cursor?: Cursor) {
  const query = new URLSearchParams({ days: String(days), limit: "50" });
  if (cursor) { query.set("before", cursor.before); query.set("before_id", cursor.before_id); }
  return `/servers/${encodeURIComponent(serverId)}/audit-statistics?${query}`;
}
export function ServerAuditStatistics({ serverId }: { serverId: string }) {
  const [days, setDays] = useState(7);
  const [refresh, setRefresh] = useState(0);
  const [data, setData] = useState<Result | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    setData(null); setLoading(true); setError(null);
    void (async () => {
      try {
        const result = await api.get<Result>(path(serverId, days), undefined, controller.signal);
        if (!controller.signal.aborted) setData(result);
      } catch (error) {
        if (!controller.signal.aborted) setError(errorMessage(error));
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    })();
    return () => controller.abort();
  }, [serverId, days, refresh]);
  async function older() {
    if (!data?.next_cursor) return;
    setLoading(true); setError(null);
    try {
      const result = await api.get<Result>(path(serverId, days, data.next_cursor));
      setData(previous => previous ? { ...result,
        events: [...previous.events, ...result.events.filter(row => !previous.events.some(old => old.id === row.id))] } : result);
    } catch (error) { setError(errorMessage(error)); }
    finally { setLoading(false); }
  }
  const stats = data?.statistics;
  const rate = stats && stats.total_executions > 0 ? `${(100 * stats.successful_executions / stats.total_executions).toFixed(1)}%` : "—";
  return <section aria-label="Server audit and statistics" className="space-y-6">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h2 className="text-lg font-semibold">Audit and statistics</h2>
      <Button variant="outline" disabled={loading} onClick={() => setRefresh(value => value + 1)}>Refresh statistics</Button>
    </div>
    {error && <p role="alert" className="text-destructive">{error}</p>}
    {loading && !data && <p role="status">Loading audit and statistics…</p>}
    {stats && <>
      <p className="text-sm text-muted-foreground">Statistics cover this server’s retained executions, including hourly history. Audit period below applies only to the event list. Totals update after the gateway flushes its metrics buffer.</p>
      <dl className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {[["Executions", stats.total_executions], ["Success rate", rate], ["Failed executions", stats.failed_executions],
          ["Average latency", duration(stats.avg_response_time === null ? null : stats.avg_response_time * 1000)]].map(([label, value]) =>
          <div key={label} className="rounded-lg border p-4"><dt className="text-sm text-muted-foreground">{label}</dt><dd className="mt-1 text-xl font-semibold">{value}</dd></div>)}
      </dl>
      <p className="text-sm">Last execution: {timestamp(stats.last_execution_time)}</p>
    </>}
    <div className="flex items-center gap-3"><h3 className="font-semibold">Execution audit</h3>
      <label className="text-sm">Period <select aria-label="Audit period" className="ml-2 rounded border bg-background p-1" value={days} disabled={loading} onChange={event => setDays(Number(event.target.value))}>
        <option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option><option value={30}>Last 30 days</option>
      </select></label>
    </div>
    <p className="text-sm text-muted-foreground">Metadata only: time, tool, gateway identity, outcome and duration. No tool arguments, financial contents or credentials. Gateway identity may be a shared service account; it does not identify the ERP OAuth user. Times use your browser’s time zone.</p>
    {data && !data.audit_enabled && <p role="status">Execution auditing is disabled on this gateway.</p>}
    {data && data.events.length === 0 && <p>No audit events in this period. Auditing starts with this release; earlier execution totals remain available above.</p>}
    {data && data.events.length > 0 && <div className="overflow-x-auto"><table className="w-full text-left text-sm">
      <thead><tr>{["Time", "Action / tool", "Gateway identity", "Outcome", "Duration"].map(label => <th key={label} className="border-b p-2">{label}</th>)}</tr></thead>
      <tbody>{data.events.map(row => <tr key={row.id}>
        <td className="border-b p-2 whitespace-nowrap">{timestamp(row.timestamp)}</td>
        <td className="border-b p-2 break-all">{row.tool || row.action}</td>
        <td className="border-b p-2 break-all">{row.actor}</td><td className="border-b p-2">{row.outcome}</td><td className="border-b p-2 whitespace-nowrap">{duration(row.duration_ms)}</td>
      </tr>)}</tbody>
    </table></div>}
    {data?.next_cursor && <Button variant="outline" disabled={loading} onClick={older}>Load older events</Button>}
    {data && <p className="text-xs text-muted-foreground">Execution audit retention: {data.audit_retention_days} days, with bounded cleanup on new calls. Aggregate metrics and individual audit events have separate retention. This operational audit is not a tamper-proof compliance ledger.</p>}
  </section>;
}
