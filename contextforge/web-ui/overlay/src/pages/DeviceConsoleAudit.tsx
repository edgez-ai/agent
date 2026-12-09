import { useAuthContext } from "@/auth/AuthContext";
import { Button } from "@/components/ui/button";
import { useRouter } from "@/router";
import { McpAudit } from "./Audit";
import { DeviceAudit } from "./DeviceAudit";

export function DeviceConsoleAudit() {
  const { user } = useAuthContext();
  const { path, navigate } = useRouter();
  const query = new URLSearchParams(path.split("?")[1]);
  const showDevice = Boolean(user?.is_admin && query.get("section") === "device");

  function selectDevice(device: boolean) {
    if (device) query.set("section", "device");
    else query.delete("section");
    const search = query.toString();
    navigate(search ? `/app/audit?${search}` : "/app/audit");
  }

  return <main className="space-y-6 p-6 lg:p-8">
    <h1 className="text-2xl font-semibold">Audit</h1>
    {user?.is_admin && <nav aria-label="Audit sources" className="flex flex-wrap gap-2">
      <Button variant={showDevice ? "outline" : "default"} aria-pressed={!showDevice} onClick={() => selectDevice(false)}>MCP audit</Button>
      <Button variant={showDevice ? "default" : "outline"} aria-pressed={showDevice} onClick={() => selectDevice(true)}>Device audit log</Button>
    </nav>}
    {showDevice ? <DeviceAudit /> : <McpAudit />}
  </main>;
}
