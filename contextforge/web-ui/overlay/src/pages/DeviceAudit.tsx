import { useEffect, useState } from "react";
import { api } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

type DeviceEvent = {
  time: string;
  actor: string;
  action: string;
  target: string;
  decision: string;
  status?: number;
  clientIp?: string;
  previousCidrs?: string[] | null;
  cidrs?: string[] | null;
};
const panel = "space-y-4 rounded-xl border bg-card p-5 shadow-sm";
const caption = "text-sm text-muted-foreground";

function formatRanges(ranges: string[] | null) {
  return ranges?.length ? ranges.join(", ") : "Any source";
}

export function DeviceAudit() {
  const [audit, setAudit] = useState<DeviceEvent[]>([]);
  const [auditFilter, setAuditFilter] = useState("");
  const [revision, setRevision] = useState(0);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    setBusy(true);
    setError("");
    api.get<DeviceEvent[]>("/api/device/audit", undefined, controller.signal)
      .then((events) => { if (!controller.signal.aborted) setAudit(events); })
      .catch(() => { if (!controller.signal.aborted) setError("Could not load the device audit log."); })
      .finally(() => { if (!controller.signal.aborted) setBusy(false); });
    return () => controller.abort();
  }, [revision]);

  const filter = auditFilter.trim().toLowerCase();
  const visibleAudit = audit.filter((event) => [event.actor, event.action, event.target, event.decision]
    .some((value) => value.toLowerCase().includes(filter)));

  return <section className={panel}>
    <div className="flex flex-wrap items-start justify-between gap-2">
      <div><h2 className="font-semibold">Device audit log</h2>
        <p className={caption}>Up to 100 recent events, including endpoint decisions, CIDR changes and policy enforcement.</p></div>
      <div className="flex flex-wrap gap-2">
        <Input className="max-w-xs" type="search" aria-label="Filter audit events" placeholder="Filter by actor, action or target"
          value={auditFilter} onChange={(event) => setAuditFilter(event.target.value)} />
        <Button type="button" variant="outline" disabled={busy} onClick={() => setRevision((value) => value + 1)}>Refresh</Button>
      </div>
    </div>
    {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
    <div className="overflow-auto">
      <table className="w-full text-left text-sm">
        <thead><tr className="border-b text-muted-foreground">{["Time", "Actor", "Action", "Target", "Outcome"].map((item) => <th key={item} className="px-3 py-2 font-medium">{item}</th>)}</tr></thead>
        <tbody>{visibleAudit.map((entry, index) => <tr key={entry.time + index} className="border-b align-top last:border-0">
          <td className="whitespace-nowrap px-3 py-3">{new Date(entry.time).toLocaleString()}</td>
          <td className="break-all px-3 py-3">{entry.actor}</td>
          <td className="px-3 py-3">{entry.action}
            {entry.previousCidrs !== undefined && <div className={caption}>Previous: {formatRanges(entry.previousCidrs)}</div>}
            {entry.cidrs !== undefined && <div className={caption}>Allowed: {formatRanges(entry.cidrs)}</div>}</td>
          <td className="break-all px-3 py-3">{entry.target}{entry.clientIp && <div className={caption}>{entry.clientIp}</div>}</td>
          <td className="whitespace-nowrap px-3 py-3"><Badge variant={entry.decision === "deny" ? "destructive" : "outline"}>
            {entry.decision}{entry.status ? ` · ${entry.status}` : ""}</Badge></td>
        </tr>)}</tbody>
      </table>
    </div>
    {!error && !visibleAudit.length && <p className={caption}>{busy ? "Loading audit events…" : "No matching audit events."}</p>}
  </section>;
}
