import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { useAuthContext } from "@/auth/AuthContext";
import { useRouter } from "@/router";
import { api, ApiError } from "@/api/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

type Endpoint = {
  id: string;
  upstream: string;
  container?: { service: string; port: number };
  methods: string[];
  allowPaths: string[];
  cidrs: string[] | null;
  ratePerMinute: number;
};
type Policy = {
  revision: number;
  remoteEnabled: boolean;
  cloudPublicKey: string;
  backgroundPermissions: string[] | null;
  grants: { principal: string; permissions: string[] }[] | null;
  endpoints: Endpoint[] | null;
};
type Binding = { id: string; domain: string; basePath: string; status: string; public: boolean; project: string; endpoint: Endpoint };
type LanRoute = { domain: string; bindingId: string; brokerUrl: string; enabled: boolean; ready: boolean };
type Review = { binding: Binding; ranges: string; allowAny: boolean; action: "approve" | "reject" | "revoke" };

const permissions = {
  inspect: "View containers and status",
  logs: "Read container logs",
  deploy: "Deploy stacks",
  operate: "Start or stop containers",
  console: "Use a container shell",
  files: "Access container files",
  admin: "Manage the Docker host",
};
const panel = "space-y-4 rounded-xl border bg-card p-5 shadow-sm";
const caption = "text-sm text-muted-foreground";

function PermissionFields({ selected, change }: { selected: string[]; change: (value: string[]) => void }) {
  return <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
    {Object.entries(permissions).map(([permission, description]) => <label key={permission}
      className="flex items-start gap-3 rounded-lg border p-3 has-[:checked]:border-primary/50 has-[:checked]:bg-muted/40">
      <input className="mt-1 accent-primary" type="checkbox" checked={selected.includes(permission)} onChange={(event) =>
        change(event.target.checked ? [...selected, permission] : selected.filter((item) => item !== permission))} />
      <span className="min-w-0"><span className="block text-sm font-medium">{permission}</span>
        <span className={caption}>{description}</span></span>
    </label>)}
  </div>;
}

function formatRanges(ranges: string[] | null) {
  return ranges?.length ? ranges.join(", ") : "Any source";
}

type Page = "docker" | "proxy";

async function deviceSettings(page: Page) {
  if (page === "docker") {
    const policy = await api.get<Policy>("/api/device/policy");
    return { policy, bindings: [], lan: [], proxy: undefined };
  }
  const [policy, bindings, lan, proxy] = await Promise.all([
    api.get<Policy>("/api/device/policy"),
    api.get<Binding[]>("/api/device/bindings"),
    api.get<LanRoute[]>("/api/device/lan"),
    api.get<{ caddy: boolean }>("/api/device/proxy"),
  ]);
  return { policy, bindings: bindings ?? [], lan: lan ?? [], proxy };
}

export function DockerAccess() {
  return <DevicePage page="docker" />;
}

export function ReverseProxy() {
  return <DevicePage page="proxy" />;
}

export function LegacyDeviceAccess() {
  const { navigate } = useRouter();
  useEffect(() => { navigate("/app/docker-access", { replace: true }); }, [navigate]);
  return null;
}

function DevicePage({ page }: { page: Page }) {
  const { user } = useAuthContext();
  if (!user?.is_admin) return <p role="alert" className="p-6">ContextForge platform administrator required.</p>;
  return <DeviceSettings key={page} page={page} />;
}

function DeviceSettings({ page }: { page: Page }) {
  const [settings, setSettings] = useState<Awaited<ReturnType<typeof deviceSettings>>>();
  const [draft, setDraft] = useState<Policy>();
  const [selection, setSelection] = useState<LanRoute>();
  const [review, setReview] = useState<Review>();
  const [busy, setBusy] = useState(true);
  const [feedback, setFeedback] = useState<{ text: string; error?: boolean }>();
  const policy = settings?.policy;
  const dirty = policy && draft && JSON.stringify(policy) !== JSON.stringify(draft);

  useEffect(() => {
    let current = true;
    deviceSettings(page).then((next) => {
      if (current) { setSettings(next); setDraft(next.policy); }
    }).catch((error: unknown) => {
      if (current) setFeedback({ text: error instanceof Error ? error.message : "Could not load device settings.", error: true });
    }).finally(() => { if (current) setBusy(false); });
    return () => { current = false; };
  }, [page]);

  async function load() {
    const next = await deviceSettings(page);
    setSettings(next);
    setDraft(next.policy);
  }

  async function perform(action: () => Promise<void>, success?: string) {
    setBusy(true);
    setFeedback(undefined);
    try {
      await action();
      if (success) setFeedback({ text: success });
    } catch (error) {
      const body = error instanceof ApiError ? error.body as { message?: unknown } | null : null;
      const text = typeof body?.message === "string" ? body.message : error instanceof Error ? error.message : "The device request failed.";
      setFeedback({ text, error: true });
    } finally {
      setBusy(false);
    }
  }

  function startReview(binding: Binding, action: Review["action"]) {
    const endpoint = policy?.endpoints?.find((item) => item.id === binding.id) ?? binding.endpoint;
    setReview({ binding, action, ranges: (endpoint.cidrs ?? []).join("\n"), allowAny: false });
  }

  const ranges = review?.ranges.split(/[\s,]+/).filter(Boolean) ?? [];
  return <main className="mx-auto w-full max-w-6xl space-y-5 p-4 md:p-8">
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{page === "docker" ? "Docker Access" : "Reverse Proxy"}</h1>
        <p className={caption}>{page === "docker" ? "Manage the cloud controller’s Docker permissions." : "Review endpoint requests and manage LAN HTTPS routes."}</p>
      </div>
      <Button variant="outline" type="button" disabled={busy || Boolean(dirty)}
        onClick={() => void perform(load)}>
        <RefreshCw className="size-4" /> Refresh
      </Button>
    </header>
    {feedback && <p role={feedback.error ? "alert" : "status"} className={feedback.error ? "text-sm text-destructive" : caption}>{feedback.text}</p>}
    {!policy || !draft || !settings ? (busy && <p role="status" className={caption}>Loading device settings…</p>) :
      <fieldset disabled={busy} className="min-w-0">
        {page === "docker" ? <div className="space-y-4">
          <section className={panel}>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div><h2 className="font-semibold">Cloud access</h2><p className={caption}>Allow the EdgeZ controller to use the permissions below.</p></div>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={draft.remoteEnabled}
                onChange={(event) => setDraft({ ...draft, remoteEnabled: event.target.checked })} /> Enable remote access</label>
            </div>
            <details><summary className="cursor-pointer text-sm font-medium">Cloud public key</summary>
              <Textarea aria-label="Cloud public key" className="mt-2 font-mono" value={draft.cloudPublicKey}
                onChange={(event) => setDraft({ ...draft, cloudPublicKey: event.target.value })} /></details>
            <h3 className="text-sm font-semibold">Background permissions</h3>
            <PermissionFields selected={draft.backgroundPermissions ?? []}
              change={(backgroundPermissions) => setDraft({ ...draft, backgroundPermissions })} />
          </section>
          <section className={panel}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-semibold">User and team grants</h2>
              <Button type="button" size="sm" variant="outline"
                onClick={() => setDraft({ ...draft, grants: [...(draft.grants ?? []), { principal: "", permissions: [] }] })}>Add grant</Button>
            </div>
            {!draft.grants?.length && <p className={caption}>No user or team grants.</p>}
            {draft.grants?.map((grant, index) => {
              const grants = draft.grants ?? [];
              const edit = (value: typeof grant) => setDraft({ ...draft, grants: grants.map((row, i) => i === index ? value : row) });
              return <div key={index} className="space-y-3 rounded-lg border p-4">
                <div className="flex flex-wrap items-end gap-3">
                  <label className="block flex-1 text-sm font-medium">Principal
                    <Input className="mt-1" value={grant.principal} placeholder="user:12 or team:3" onChange={(event) => edit({ ...grant, principal: event.target.value })} />
                  </label>
                  <Button type="button" size="sm" variant="ghost" onClick={() => setDraft({ ...draft, grants: grants.filter((_, i) => i !== index) })}>Remove</Button>
                </div>
                <PermissionFields selected={grant.permissions} change={(values) => edit({ ...grant, permissions: values })} />
              </div>;
            })}
            <div className="flex flex-wrap items-center gap-2 border-t pt-4">
              <Button type="button" disabled={!dirty} onClick={() => void perform(async () => {
                await api.put("/api/device/policy", { ...policy, revision: draft.revision, remoteEnabled: draft.remoteEnabled,
                  cloudPublicKey: draft.cloudPublicKey, grants: draft.grants, backgroundPermissions: draft.backgroundPermissions });
                await load();
              }, "Docker permissions saved. Existing remote sessions were disconnected.")}>Save Docker permissions</Button>
              <Button type="button" variant="ghost" disabled={!dirty} onClick={() => setDraft(policy)}>Discard changes</Button>
            </div>
          </section>
        </div> : <div className="space-y-4">
          <section className={panel}>
            <h2 className="font-semibold">Endpoint approvals</h2>
            <p className={caption}>Review the destination and request limits, then choose which IP ranges may reach it.</p>
            {!settings.bindings.length && <p className={caption}>No domain requests.</p>}
            {[...settings.bindings].sort((a, b) => Number(a.status === "approved") - Number(b.status === "approved")).map((binding) => {
              const approved = binding.status === "approved";
              const endpoint = policy.endpoints?.find((item) => item.id === binding.id) ?? binding.endpoint;
              return <article key={binding.id} className="space-y-3 rounded-lg border p-4">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0"><h3 className="break-all font-medium">{binding.domain}{binding.basePath}</h3>
                    <p className={caption}>{binding.project} · {binding.public ? "Public application" : "Organization sign-in"}</p></div>
                  <Badge variant={approved ? "secondary" : "outline"}>{approved ? "Approved" : "Needs review"}</Badge>
                </div>
                <dl className="grid gap-2 text-sm sm:grid-cols-2">
                  <div><dt className={caption}>Upstream</dt><dd className="break-all">{endpoint.container ? `${endpoint.container.service}:${endpoint.container.port}` : endpoint.upstream}</dd></div>
                  <div><dt className={caption}>{approved ? "Allowed source networks" : "Requested source networks"}</dt><dd className="break-all">{formatRanges(endpoint.cidrs)}</dd></div>
                  <div><dt className={caption}>Methods and limit</dt><dd>{endpoint.methods.join(", ")} · {endpoint.ratePerMinute}/min</dd></div>
                  <div><dt className={caption}>Allowed paths</dt><dd className="break-all">{endpoint.allowPaths.join(", ")}</dd></div>
                </dl>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" type="button" variant={approved ? "outline" : "default"} onClick={() => startReview(binding, "approve")}>
                    {approved ? "Edit allowed networks" : "Review request"}
                  </Button>
                  <Button size="sm" type="button" variant="ghost" onClick={() => startReview(binding, approved ? "revoke" : "reject")}>
                    {approved ? "Revoke access" : "Reject request"}
                  </Button>
                </div>
                {review?.binding.id === binding.id && <form className="space-y-3 rounded-lg bg-muted/50 p-4" onSubmit={(event) => {
                  event.preventDefault();
                  if (review.action === "approve" && !ranges.length && !review.allowAny) return;
                  void perform(async () => {
                    await api.put("/api/device/bindings", { id: binding.id, revision: policy.revision, approve: review.action === "approve",
                      reject: review.action === "reject", ...(review.action === "approve" ? { cidrs: ranges } : {}) });
                    setReview(undefined);
                    await load();
                  }, "Endpoint decision saved.");
                }}>
                  {review.action === "approve" ? <>
                    <label className="block text-sm font-medium">Allowed IPv4 or IPv6 networks
                      <Textarea className="mt-1 font-mono" value={review.ranges} placeholder="192.168.12.0/24"
                        onChange={(event) => setReview({ ...review, ranges: event.target.value, allowAny: false })} />
                    </label>
                    <p className={caption}>Enter CIDRs separated by spaces, commas or new lines. The agent checks the source IP on both LAN and cloud routes.</p>
                    {!ranges.length && <label className="flex items-center gap-2 text-sm">
                      <input type="checkbox" checked={review.allowAny} onChange={(event) => setReview({ ...review, allowAny: event.target.checked })} />
                      Allow any source permitted by the endpoint’s other rules
                    </label>}
                  </> : <p className="text-sm">{review.action === "reject" ?
                    "Reject this request so the endpoint stays inaccessible. The project can submit a new request." :
                    "Stop routing traffic to this endpoint. Reapproval is required to resume access."}</p>}
                  <div className="flex flex-wrap gap-2">
                    <Button type="submit" variant={review.action === "approve" ? "default" : "destructive"}
                      disabled={review.action === "approve" && !ranges.length && !review.allowAny}>
                      {review.action === "approve" ? (approved ? "Save networks" : "Approve endpoint") : review.action === "reject" ? "Confirm rejection" : "Confirm revocation"}
                    </Button>
                    <Button type="button" variant="ghost" onClick={() => setReview(undefined)}>Cancel</Button>
                  </div>
                </form>}
              </article>;
            })}
          </section>
          <section className={panel}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div><h2 className="font-semibold">LAN HTTPS</h2><p className={caption}>Serve approved application domains on the device’s local HTTPS listener.</p></div>
              <Badge variant="outline">{settings.proxy?.caddy ? "Caddy TLS" : "Agent TLS"}</Badge>
            </div>
            {settings.lan.map((route) => <div key={route.domain} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3">
              <div><p className="break-all text-sm font-medium">{route.domain}</p><p className={caption}>
                {!route.enabled ? "Disabled" : route.ready ? "Certificate ready" : "Waiting for certificate or approval"}</p></div>
              <Button type="button" variant="outline" size="sm" onClick={() => setSelection(route)}>Configure</Button>
            </div>)}
            <Button type="button" variant="outline" onClick={() => setSelection({ domain: "", bindingId: "", brokerUrl: "", enabled: false, ready: false })}>Add LAN route</Button>
            {selection && <form className="max-w-2xl space-y-3 rounded-lg border p-4" onSubmit={(event) => {
              event.preventDefault();
              const brokerToken = new FormData(event.currentTarget).get("brokerToken");
              void perform(async () => {
                const { domain, bindingId, brokerUrl, enabled } = selection;
                await api.post("/api/device/lan", { domain, bindingId, brokerUrl, enabled, brokerToken });
                setSelection(undefined);
                await load();
              }, "LAN route saved.");
            }}>
              <label className="block text-sm font-medium">Approved domain
                <select className="mt-1 block w-full rounded-md border bg-background p-2" required value={selection.bindingId} onChange={(event) => {
                  const binding = settings.bindings.find((item) => item.id === event.target.value);
                  setSelection({ ...selection, bindingId: binding?.id ?? "", domain: binding?.domain ?? "" });
                }}>
                  <option value="">Select an approved public domain</option>
                  {selection.bindingId && !settings.bindings.some((binding) => binding.id === selection.bindingId && binding.status === "approved") &&
                    <option value={selection.bindingId}>{selection.domain} (approval required)</option>}
                  {settings.bindings.filter((binding) => binding.status === "approved" && binding.public && binding.basePath === "/" && binding.endpoint.container)
                    .map((binding) => <option key={binding.id} value={binding.id}>{binding.domain}</option>)}
                </select>
              </label>
              <label className="block text-sm font-medium">Certificate broker URL
                <Input type="url" required className="mt-1" value={selection.brokerUrl} onChange={(event) => setSelection({ ...selection, brokerUrl: event.target.value })} />
              </label>
              <label className="block text-sm font-medium">Certificate broker token
                <Input className="mt-1" type="password" name="brokerToken" autoComplete="new-password" />
              </label>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={selection.enabled}
                onChange={(event) => setSelection({ ...selection, enabled: event.target.checked })} /> Enable LAN route</label>
              <div className="flex gap-2"><Button type="submit">Save route</Button>
                <Button type="button" variant="ghost" onClick={() => setSelection(undefined)}>Cancel</Button></div>
            </form>}
          </section>
        </div>}
      </fieldset>}
  </main>;
}
