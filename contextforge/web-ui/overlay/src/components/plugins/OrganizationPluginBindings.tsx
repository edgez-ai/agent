import { useState } from "react";
import type { FormEvent } from "react";
import { api } from "@/api/client";
import { Button } from "@/components/ui/button";
import type { PluginSummary, ToolPluginBindingListResponse, ToolPluginBindingResponse } from "@/generated/types";
import { useQuery } from "@/hooks/useQuery";
import type { Tool } from "@/types/tool";

const path = "/organization-plugin-bindings";
const modes = ["enforce", "permissive", "sequential", "concurrent", "transform", "audit", "fire_and_forget", "disabled"];

export function OrganizationPluginBindings({ plugins }: { plugins: PluginSummary[] }) {
  const { data, error, isLoading, refetch } = useQuery<ToolPluginBindingListResponse>(path);
  const { data: tools } = useQuery<Tool[]>("/tools?limit=0&include_inactive=true");
  const { data: editablePlugins } = useQuery<string[]>("/organization-plugin-options");
  const allowedPlugins = plugins.filter((entry) => editablePlugins?.includes(entry.name));
  const [tool, setTool] = useState("*");
  const [plugin, setPlugin] = useState("");
  const [mode, setMode] = useState("enforce");
  const [priority, setPriority] = useState(50);
  const [config, setConfig] = useState("{}");
  const [onError, setOnError] = useState("");
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  function select(binding: NonNullable<ToolPluginBindingResponse>) {
    setTool(binding.toolName);
    setPlugin(binding.pluginId);
    setMode(binding.mode);
    setPriority(binding.priority);
    setConfig(JSON.stringify(binding.config, null, 2));
    setOnError(binding.onError ?? "");
    setEditing(true);
    setMessage("");
  }

  function reset() {
    setTool("*");
    setPlugin("");
    setMode("enforce");
    setPriority(50);
    setConfig("{}");
    setOnError("");
    setEditing(false);
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    let configuration: unknown;
    try {
      configuration = JSON.parse(config);
      if (typeof configuration !== "object" || configuration === null || Array.isArray(configuration)) {
        throw new Error();
      }
    } catch {
      setMessage("Enter a JSON object for plugin configuration.");
      return;
    }
    setBusy(true);
    setMessage("");
    try {
      await api.post(path, {
        tool_names: [tool], plugin_id: plugin, mode, priority, config: configuration,
        on_error: onError || null,
      });
      await refetch();
      reset();
      setMessage("Plugin binding saved.");
    } catch {
      setMessage("The plugin binding could not be saved.");
    } finally {
      setBusy(false);
    }
  }

  async function remove(binding: NonNullable<ToolPluginBindingResponse>) {
    if (!window.confirm(`Remove ${binding.pluginId} from ${binding.toolName}?`)) return;
    setBusy(true);
    setMessage("");
    try {
      await api.delete(`${path}/${encodeURIComponent(binding.id)}`);
      await refetch();
      reset();
      setMessage("Plugin binding removed.");
    } catch {
      setMessage("The plugin binding could not be removed.");
    } finally {
      setBusy(false);
    }
  }

  const bindings = data?.bindings?.filter((binding) => binding !== null) ?? [];
  const inputStyle = "mt-1 block w-full rounded-md border border-border bg-background px-2 py-1";
  return (
    <section className="mb-6 space-y-4 rounded-lg border border-border p-4" aria-labelledby="organization-plugin-bindings">
      <h2 id="organization-plugin-bindings" className="font-semibold">Organization plugin bindings</h2>
      {isLoading ? <p role="status">Loading bindings…</p> : error ? (
        <p role="alert">Plugin bindings could not be loaded.</p>
      ) : bindings.length === 0 ? (
        <p className="text-sm text-muted-foreground">No plugin bindings are configured for this organization.</p>
      ) : (
        <ul className="divide-y divide-border">
          {bindings.map((binding) => (
            <li key={binding.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
              <span>{binding.pluginId} · {binding.toolName === "*" ? "All tools" : binding.toolName} · {binding.mode}</span>
              <span className="flex gap-2">
                <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => select(binding)}>Edit</Button>
                <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void remove(binding)}>Remove</Button>
              </span>
            </li>
          ))}
        </ul>
      )}
      {(allowedPlugins.length > 0 || editing) && (
        <form className="grid gap-3 text-sm sm:grid-cols-2" onSubmit={(event) => void save(event)}>
          <label>Tool
            <select className={inputStyle} value={tool} disabled={editing || busy} onChange={(event) => setTool(event.target.value)}>
              <option value="*">All tools</option>
              {editing && tool !== "*" && !tools?.some((entry) => entry.name === tool) && <option>{tool}</option>}
              {tools?.map((entry) => <option key={entry.id} value={entry.name}>{entry.name}</option>)}
            </select>
          </label>
          <label>Plugin
            <select className={inputStyle} value={plugin} required disabled={editing || busy} onChange={(event) => setPlugin(event.target.value)}>
              <option value="">Select a plugin</option>
              {editing && !allowedPlugins.some((entry) => entry.name === plugin) && <option>{plugin}</option>}
              {allowedPlugins.map((entry) => <option key={entry.name}>{entry.name}</option>)}
            </select>
          </label>
          <label>Mode
            <select className={inputStyle} value={mode} onChange={(event) => setMode(event.target.value)}>
              {!modes.includes(mode) && <option>{mode}</option>}
              {modes.map((entry) => <option key={entry}>{entry}</option>)}
            </select>
          </label>
          <label>Priority
            <input className={inputStyle} type="number" min={1} max={1000} required value={priority} onChange={(event) => setPriority(event.target.valueAsNumber)} />
          </label>
          <label>Error handling
            <select className={inputStyle} value={onError} onChange={(event) => setOnError(event.target.value)}>
              <option value="">Plugin default</option>
              <option value="fail">Fail</option>
              <option value="ignore">Ignore</option>
              <option value="disable">Disable</option>
            </select>
          </label>
          <label className="sm:col-span-2">Configuration (JSON)
            <textarea className={inputStyle} rows={4} value={config} onChange={(event) => setConfig(event.target.value)} />
          </label>
          <div className="flex gap-2 sm:col-span-2">
            <Button type="submit" disabled={busy || !plugin}>{editing ? "Save binding" : "Add binding"}</Button>
            {editing && <Button type="button" variant="outline" disabled={busy} onClick={reset}>Cancel</Button>}
          </div>
        </form>
      )}
      {message && <p role="status" className="text-sm">{message}</p>}
    </section>
  );
}
