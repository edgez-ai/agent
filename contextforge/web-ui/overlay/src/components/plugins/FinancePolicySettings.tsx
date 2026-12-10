import { useEffect, useState, type FormEvent } from "react";
import { api, ApiError } from "@/api/client";
import { Button } from "@/components/ui/button";

type Settings = { enabled_tools: string[]; max_results: number; max_offset: number; max_days: number;
  deny_terms: string[]; mask_fields: string[]; model_mode: "off" | "enforce" | "observe"; instructions: string;
  llm_endpoint: string; llm_model: string; llm_model_digest: string; llm_require_gpu: boolean };
type Policy = { revision: number; settings: Settings; defaults: Settings; base_prompt: string;
  history: { revision: number; settings: Settings; created_at: string }[] };
const endpoint = "/servers/0272fa0fa3fd5e64b42898a53615960c/finance-policy";
const tools = ["list-invoices", "get-invoice", "list-bank-transactions"];
const field = "w-full rounded border bg-background p-2 text-sm";
export function FinancePolicySettings() {
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [draft, setDraft] = useState<Settings | null>(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function load() {
    setError("");
    try { const result = await api.get<Policy>(endpoint); setPolicy(result); setDraft(result.settings); }
    catch (e) { setError(e instanceof ApiError && e.status === 403 ? "Administrator configuration permission is required." : "Cannot load finance policy. Check your session and gateway version."); }
  }
  useEffect(() => { void load(); }, []);
  function update<K extends keyof Settings>(key: K, value: Settings[K]) { setDraft(previous => previous && ({ ...previous, [key]: value })); setMessage(""); }
  async function save(event: FormEvent) {
    event.preventDefault(); if (!draft || !policy) return;
    setBusy(true); setError(""); setMessage("");
    try {
      const settings = { ...draft, deny_terms: draft.deny_terms.map(t => t.trim()).filter(Boolean), mask_fields: draft.mask_fields.map(t => t.trim()).filter(Boolean) };
      const result = await api.put<{ revision: number; settings: Settings }>(endpoint, { expected_revision: policy.revision, settings });
      await load(); setMessage(`Saved revision ${result.revision}. New requests use this configuration without restarting the gateway.`);
    } catch (e) { setError(e instanceof ApiError && e.status === 409 ? "Another administrator changed the policy. Reload before saving; your draft is still shown." : "Could not save. Check the rule limits and your configuration permission."); }
    finally { setBusy(false); }
  }
  const bytes = new TextEncoder().encode(draft?.instructions || "").length;
  return <section aria-label="Finance policy configuration" className="space-y-4 rounded border p-4">
    <h3 className="font-semibold">Finance policy configuration</h3>
    <p className="text-sm text-muted-foreground">Bank/account identifiers, personal IDs, emails, phones and secrets remain masked in every mode. LLM approval is optional and uses your configured endpoint. Do not enter bank data or credentials in policy instructions.</p>
    {error && <p role="alert">{error}</p>}
    {message && <p role="status">{message}</p>}
    {!draft || !policy ? <Button type="button" variant="outline" onClick={() => void load()}>Reload configuration</Button> : <form onSubmit={save} className="space-y-4">
      <p>Active revision: {policy.revision}</p>
      <fieldset disabled={busy} className="space-y-4">
        <legend className="font-medium">Additional rules</legend>
        <div className="flex flex-wrap gap-4">{tools.map(tool => <label key={tool} className="flex gap-2"><input type="checkbox" checked={draft.enabled_tools.includes(tool)} onChange={e => update("enabled_tools", e.target.checked ? [...draft.enabled_tools, tool] : draft.enabled_tools.filter(t => t !== tool))} />{tool}</label>)}</div>
        <div className="grid gap-3 md:grid-cols-3">{([['max_results', 'Maximum results', 1, 100], ['max_offset', 'Maximum offset', 0, 10000], ['max_days', 'Maximum date range (days)', 1, 366]] as const).map(([key, label, min, max]) => <label key={key}>{label}<input className={field} type="number" min={min} max={max} required value={draft[key]} onChange={e => update(key, Number(e.target.value))} /></label>)}</div>
        <label className="block">Additional blocked terms<textarea className={field} rows={3} value={draft.deny_terms.join('\n')} onChange={e => update('deny_terms', e.target.value.split('\n'))} /><span className="text-xs">One per line, up to 32 terms of 64 characters. Case-insensitive; checks request arguments and masked results.</span></label>
        <label className="block">Additional fields to mask<textarea className={field} rows={3} value={draft.mask_fields.join('\n')} onChange={e => update('mask_fields', e.target.value.split('\n'))} /><span className="text-xs">One field name per line, up to 32. Adds whole-value masking to the fixed categories.</span></label>
        <label className="block">LLM approval<select className={field} value={draft.model_mode} onChange={e => update('model_mode', e.target.value as Settings['model_mode'])}><option value="off">Off — use rules and masking</option><option value="enforce">Enforce — model rejection blocks the response</option><option value="observe">Observe — log model rejection and return rule-masked data</option></select></label>
        {draft.model_mode === 'off' && <p role="note" className="rounded border p-3 text-sm">No LLM requests are sent. Read permissions, hard rules and masking remain active.</p>}
        {draft.model_mode === 'observe' && <p role="note" className="rounded border p-3 text-sm">Observe mode ignores a valid model rejection. Fixed masking and hard-rule rejection remain active; an unavailable or invalid model response still blocks the request.</p>}
        <label className="block">LLM endpoint (Ollama API)<input className={field} type="url" placeholder="http://host.docker.internal:11434" required={draft.model_mode !== 'off'} value={draft.llm_endpoint} onChange={e => update('llm_endpoint', e.target.value)} /><span className="text-xs">Address reachable from ContextForge. Ollama runs separately on your host or another server. URLs must not contain credentials.</span></label>
        <div className="grid gap-3 md:grid-cols-2"><label>Model<input className={field} placeholder="qwen3:8b" required={draft.model_mode !== 'off'} value={draft.llm_model} onChange={e => update('llm_model', e.target.value)} /></label><label>Model digest<input className={field} placeholder="sha256:…" required={draft.model_mode !== 'off'} value={draft.llm_model_digest} onChange={e => update('llm_model_digest', e.target.value)} /><span className="text-xs">Pin the digest reported by the endpoint's /api/tags response.</span></label></div>
        <label className="flex gap-2"><input type="checkbox" checked={draft.llm_require_gpu} onChange={e => update('llm_require_gpu', e.target.checked)} />Require GPU for LLM approval</label>
        <details><summary>Fixed model instructions</summary><pre className="whitespace-pre-wrap text-xs">{policy.base_prompt}</pre></details>
        <label className="block">Additional model instructions<textarea className={field} rows={5} value={draft.instructions} onChange={e => update('instructions', e.target.value)} /><span className="text-xs">{bytes}/512 UTF-8 bytes. Appended to the fixed instructions; cannot disable deterministic masking or permissions.</span></label>
        <div className="flex flex-wrap gap-2"><Button type="submit" disabled={busy || bytes > 512 || !draft.enabled_tools.length}>Save policy</Button><Button type="button" variant="outline" onClick={() => { setDraft(policy.defaults); setMessage('Default settings loaded into the draft. Save to apply.'); }}>Use defaults</Button><Button type="button" variant="outline" onClick={() => void load()}>Reload configuration</Button></div>
        <label className="block">Restore a previous configuration<select className={field} value="" onChange={e => { const previous = policy.history.find(row => row.revision === Number(e.target.value)); if (previous) { setDraft(previous.settings); setMessage(`Revision ${previous.revision} loaded into the draft. Save to create a new revision.`); } }}><option value="">Choose a revision</option>{policy.history.map(row => <option key={row.revision} value={row.revision}>Revision {row.revision} · {row.created_at}</option>)}</select></label>
      </fieldset>
    </form>}
  </section>;
}
