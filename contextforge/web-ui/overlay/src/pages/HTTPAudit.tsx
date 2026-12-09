import { useEffect, useState } from "react";
import { api } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

type Transport = "cloud" | "lan";
type HTTPEvent = {
  time: string;
  requestId?: string;
  actor: string;
  target: string;
  decision: string;
  status?: number;
  clientIp?: string;
  http: {
    transport: Transport;
    signature?: "verified" | "unverified";
    domain?: string;
    method?: string;
    durationMs?: number;
  };
};

export function HTTPAudit() {
  const [transport, setTransport] = useState<Transport | "all">("cloud");
  const [events, setEvents] = useState<HTTPEvent[]>([]);
  const [cloudLastSeen, setCloudLastSeen] = useState<string>();
  const [revision, setRevision] = useState(0);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    const path = "/api/device/http-audit" + (transport === "all" ? "" : `?transport=${transport}`);
    setBusy(true);
    setError("");
    api.get<HTTPEvent[]>(path, undefined, controller.signal).then((rows) => {
      if (controller.signal.aborted) return;
      setEvents(rows);
      if (transport === "cloud") setCloudLastSeen(rows.find((row) => row.http.signature === "verified")?.time);
    }).catch(() => {
      if (!controller.signal.aborted) setError("Could not load HTTP request audit.");
    }).finally(() => {
      if (!controller.signal.aborted) setBusy(false);
    });
    return () => controller.abort();
  }, [transport, revision]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") setRevision((value) => value + 1);
    }, 15_000);
    return () => window.clearInterval(timer);
  }, []);

  return <section className="space-y-4 rounded-xl border bg-card p-5 shadow-sm" aria-label="HTTP requests at the Agent">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h2 className="font-semibold">HTTP requests at the Agent</h2>
        <p className="text-sm text-muted-foreground">Up to 100 completed or denied application requests that reached this device. Refreshes every 15 seconds.</p>
      </div>
      <Button type="button" variant="outline" disabled={busy} onClick={() => setRevision((value) => value + 1)}>Refresh</Button>
    </div>
    <div className="flex flex-wrap items-end gap-3">
      <label className="text-sm font-medium">Traffic source
        <select className="ml-2 rounded-md border bg-background p-2" value={transport}
          onChange={(event) => {
            setEvents([]);
            setTransport(event.target.value as Transport | "all");
          }}>
          <option value="cloud">EdgeZ cloud tunnel</option>
          <option value="lan">LAN HTTPS</option>
          <option value="all">All application requests</option>
        </select>
      </label>
      {transport === "cloud" && !busy && !error && <p className="text-sm text-muted-foreground">
        {cloudLastSeen ? `Latest verified request: ${new Date(cloudLastSeen).toLocaleString()}` : "No verified cloud requests in this view."}
      </p>}
    </div>
    {busy && <p role="status" className="text-sm text-muted-foreground">Loading HTTP audit…</p>}
    {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
    {!busy && !error && events.length === 0 && <p className="text-sm text-muted-foreground">No HTTP requests recorded for this source.</p>}
    {events.length > 0 && <div className="overflow-auto">
      <table className="w-full text-left text-sm">
        <thead><tr className="border-b text-muted-foreground">{["Time", "Source", "Method", "Domain", "Result", "Duration", "Client IP", "Actor", "Request ID"].map((item) =>
          <th key={item} className="px-3 py-2 font-medium">{item}</th>)}</tr></thead>
        <tbody>{events.map((event, index) => <tr key={event.requestId || `${event.time}-${index}`} className="border-b align-top last:border-0">
          <td className="whitespace-nowrap px-3 py-2">{new Date(event.time).toLocaleString()}</td>
          <td className="whitespace-nowrap px-3 py-2">
            {event.http.transport === "lan" ? "LAN HTTPS" : event.http.signature === "verified" ? "Cloud · Verified" : "Cloud · Unverified"}
          </td>
          <td className="px-3 py-2">{event.http.method || "—"}</td>
          <td className="break-all px-3 py-2">{event.http.domain || "—"}</td>
          <td className="whitespace-nowrap px-3 py-2"><Badge variant={event.status && event.status >= 400 ? "destructive" : "outline"}>
            {event.status || "—"} · {event.decision}</Badge></td>
          <td className="whitespace-nowrap px-3 py-2">{event.http.durationMs === undefined ? "—" : `${event.http.durationMs.toFixed(1)} ms`}</td>
          <td className="px-3 py-2">{event.clientIp || "—"}</td>
          <td className="break-all px-3 py-2">{event.actor || "—"}</td>
          <td className="break-all px-3 py-2 font-mono">{event.requestId || "—"}</td>
        </tr>)}</tbody>
      </table>
    </div>}
  </section>;
}
