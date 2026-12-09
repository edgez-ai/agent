import { useEffect, useState } from "react";
import { api, ApiError } from "@/api/client";
import { Button } from "@/components/ui/button";

export type Conversation = { id: string; user_id: string; session_id: string; subject_id: string | null; source: string };
type Row = Conversation & { requests: number; last_request: string };
type Cursor = { before: string; before_id: string };
type Page = { conversations: Row[]; next_cursor: Cursor | null; retention_days: number };

export function ConversationInfo({ conversation }: { conversation: Conversation }) {
  return <aside aria-label="Conversation metadata" className="space-y-2 rounded border p-4 text-sm">
    <h2 className="font-semibold">Conversation</h2>
    <dl className="grid gap-3 md:grid-cols-3">
      {[["OpenAI session", conversation.session_id], ["OpenAI subject", conversation.subject_id || "Not supplied"], ["ContextForge user ID", conversation.user_id]].map(([label, value]) =>
        <div key={label}><dt className="text-xs text-muted-foreground">{label}</dt><dd className="break-all font-mono">{value}</dd></div>)}
    </dl>
    <p className="text-xs text-muted-foreground">Session and subject are client-supplied correlation IDs, not authentication. Each request remains independently authorized and traced. Conversation text is not collected.</p>
  </aside>;
}

export function ConversationList({ server, select }: { server: string; select: (id: string) => void }) {
  const [days, setDays] = useState(1); const [version, setVersion] = useState(0);
  const [page, setPage] = useState<Page | null>(null); const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const url = (cursor?: Cursor) => {
    const query = new URLSearchParams({ days: String(days), limit: "50" });
    if (cursor) { query.set("before", cursor.before); query.set("before_id", cursor.before_id); }
    return `/servers/${encodeURIComponent(server)}/conversations?${query}`;
  };
  const failure = (error: unknown) => error instanceof ApiError && error.status === 403 ? "You do not have permission to read these conversations." : "Could not load conversations. Try refreshing.";
  useEffect(() => {
    const controller = new AbortController(); setLoading(true); setError(null); setPage(null);
    void (async () => { try {
      const data = await api.get<Page>(url(), undefined, controller.signal);
      if (!controller.signal.aborted) setPage(data);
    } catch (error) { if (!controller.signal.aborted) setError(failure(error)); }
    finally { if (!controller.signal.aborted) setLoading(false); } })();
    return () => controller.abort();
  }, [server, days, version]);
  async function older() {
    if (!page?.next_cursor) return; setLoading(true); setError(null);
    try { const data = await api.get<Page>(url(page.next_cursor));
      setPage(old => old ? { ...data, conversations: [...old.conversations, ...data.conversations.filter(row => !old.conversations.some(item => item.id === row.id))] } : data);
    } catch (error) { setError(failure(error)); } finally { setLoading(false); }
  }
  return <section aria-label="MCP conversations" className="space-y-4">
    <h2 className="text-lg font-semibold">Conversations</h2>
    <p className="text-sm text-muted-foreground">Tool calls grouped by OpenAI session and subject within the authenticated ContextForge account and selected virtual server. Calls without a valid session remain in Requests.</p>
    <div className="flex gap-3"><label className="text-sm">Period <select aria-label="Conversation period" disabled={loading} value={days} className="ml-2 rounded border bg-background p-2" onChange={event => setDays(Number(event.target.value))}>
      <option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option></select></label>
      <Button variant="outline" disabled={loading} onClick={() => setVersion(v => v + 1)}>Refresh conversations</Button></div>
    {error && <p role="alert" className="text-destructive">{error}</p>}
    {loading && !page && <p role="status">Loading conversations…</p>}
    {page && <>
      {page.conversations.length === 0 ? <p>No conversations in this period. Grouping starts when a client supplies a valid openai/session ID; earlier and ungrouped requests remain available.</p> :
      <div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead><tr>{["Last request", "OpenAI session", "OpenAI subject", "ContextForge user ID", "Requests"].map(label => <th className="border-b p-2" key={label}>{label}</th>)}</tr></thead>
        <tbody>{page.conversations.map(row => <tr key={row.id}>
          <td className="border-b p-2 whitespace-nowrap">{new Date(row.last_request).toLocaleString()}</td>
          <td className="border-b p-2"><Button variant="link" aria-label={`Open conversation ${row.session_id}`} onClick={() => select(row.id)}><span className="max-w-64 truncate font-mono">{row.session_id}</span></Button></td>
          <td className="border-b p-2 break-all">{row.subject_id || "Not supplied"}</td>
          <td className="border-b p-2 break-all">{row.user_id}</td><td className="border-b p-2">{row.requests}</td>
        </tr>)}</tbody></table></div>}
      {page.next_cursor && <Button variant="outline" disabled={loading} onClick={older}>Load older conversations</Button>}
      <p className="text-xs text-muted-foreground">Counts cover captured requests within the selected {days}-day period. Separate traces and their waterfalls remain intact.</p>
    </>}
  </section>;
}
