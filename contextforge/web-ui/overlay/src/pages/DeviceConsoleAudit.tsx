import { useAuthContext } from "@/auth/AuthContext";
import { Button } from "@/components/ui/button";
import { useRouter } from "@/router";
import { McpAudit } from "./Audit";
import { DeviceAudit } from "./DeviceAudit";
import { HTTPAudit } from "./HTTPAudit";

export function DeviceConsoleAudit() {
  const { user } = useAuthContext();
  const { path, navigate } = useRouter();
  const query = new URLSearchParams(path.split("?")[1]);
  const section = user?.is_admin ? query.get("section") : null;

  function selectAudit(next?: "device" | "http") {
    if (next) query.set("section", next);
    else query.delete("section");
    const search = query.toString();
    navigate(search ? `/app/audit?${search}` : "/app/audit");
  }

  return <main className="space-y-6 p-6 lg:p-8">
    <h1 className="text-2xl font-semibold">Audit</h1>
    {user?.is_admin && <nav aria-label="Audit sources" className="flex flex-wrap gap-2">
      <Button variant={section === "device" || section === "http" ? "outline" : "default"} aria-pressed={section !== "device" && section !== "http"} onClick={() => selectAudit()}>MCP audit</Button>
      <Button variant={section === "device" ? "default" : "outline"} aria-pressed={section === "device"} onClick={() => selectAudit("device")}>Device audit log</Button>
      <Button variant={section === "http" ? "default" : "outline"} aria-pressed={section === "http"} onClick={() => selectAudit("http")}>HTTP request audit</Button>
    </nav>}
    {section === "device" ? <DeviceAudit /> : section === "http" ? <HTTPAudit /> : <McpAudit />}
  </main>;
}
