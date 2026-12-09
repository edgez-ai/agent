import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "@/api/client";
import { DeviceConsoleAudit } from "./DeviceConsoleAudit";
import { DockerAccess, LegacyDeviceAccess, ReverseProxy } from "./DeviceAccess";

const auth = vi.hoisted(() => ({ user: { is_admin: true } }));
const router = vi.hoisted(() => ({ path: "/app/audit", navigate: vi.fn() }));
vi.mock("@/auth/AuthContext", () => ({ useAuthContext: () => auth }));
vi.mock("@/router", () => ({ useRouter: () => router }));
vi.mock("@/api/client", async (original) => ({
  ...await original<typeof import("@/api/client")>(),
  api: { get: vi.fn(), put: vi.fn() },
}));

const policy = { revision: 12, remoteEnabled: true, cloudPublicKey: "", backgroundPermissions: [], grants: [], endpoints: [] };
const proposal = { id: "proposal", domain: "erp.test", basePath: "/", status: "pending", public: true, project: "ERP",
  endpoint: { container: { service: "erp", port: 8080 }, methods: ["GET"], allowPaths: ["/"], cidrs: null, ratePerMinute: 60 } };

describe("Device console pages", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    auth.user.is_admin = true;
    router.path = "/app/audit";
  });

  it("uses a dedicated Docker page and replaces the old bookmark", async () => {
    vi.mocked(api.get).mockResolvedValue(policy);
    render(<><DockerAccess /><LegacyDeviceAccess /></>);
    expect(await screen.findByText("Background permissions")).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledTimes(1);
    expect(api.get).toHaveBeenCalledWith("/api/device/policy");
    expect(router.navigate).toHaveBeenCalledWith("/app/docker-access", { replace: true });
  });

  it("approves a pending request with reviewed CIDRs inside Reverse Proxy", async () => {
    vi.mocked(api.get).mockImplementation(async (path) => {
      if (path === "/api/device/policy") return policy;
      if (path === "/api/device/bindings") return [proposal];
      return [];
    });
    render(<ReverseProxy />);
    fireEvent.click(await screen.findByRole("button", { name: "Review request" }));
    const approve = screen.getByRole("button", { name: "Approve endpoint" });
    expect(approve).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Allowed IPv4 or IPv6 networks"), { target: { value: "192.168.12.0/24" } });
    fireEvent.click(approve);
    await waitFor(() => expect(api.put).toHaveBeenCalledWith("/api/device/bindings",
      { id: "proposal", revision: 12, approve: true, reject: false, cidrs: ["192.168.12.0/24"] }));
    expect(await screen.findByText("Endpoint decision saved.")).toBeInTheDocument();
  });

  it("loads the device audit inside Audit and retains the MCP trace link on return", async () => {
    router.path += "?server=finance&trace=xyz&section=device";
    vi.mocked(api.get).mockResolvedValue([{ time: "2026-12-09T10:00:00Z", actor: "admin@example.test",
      action: "binding.approve", target: "erp.test", decision: "complete", cidrs: ["192.168.12.0/24"] }]);
    render(<DeviceConsoleAudit />);
    expect(await screen.findByText("binding.approve")).toBeInTheDocument();
    expect(vi.mocked(api.get).mock.calls.map(([path]) => path)).toEqual(["/api/device/audit"]);
    fireEvent.click(screen.getByRole("button", { name: "MCP audit" }));
    expect(router.navigate).toHaveBeenCalledWith("/app/audit?server=finance&trace=xyz");
  });

  it("opens the signed-cloud HTTP audit and filters LAN on the server", async () => {
    router.path += "?section=http";
    vi.mocked(api.get).mockResolvedValue([{ time: "2026-12-09T10:00:00Z", requestId: "verified-request", status: 204,
      decision: "complete", clientIp: "192.0.2.3",
      http: { transport: "cloud", signature: "verified", method: "GET", domain: "erp.test", durationMs: 21.3 } }]);
    render(<DeviceConsoleAudit />);
    expect(await screen.findByText("Cloud · Verified")).toBeInTheDocument();
    expect(screen.getByText("21.3 ms")).toBeInTheDocument();
    expect(vi.mocked(api.get).mock.calls[0]?.[0]).toBe("/api/device/http-audit?transport=cloud");
    fireEvent.change(screen.getByRole("combobox", { name: "Traffic source" }), { target: { value: "lan" } });
    await waitFor(() => expect(vi.mocked(api.get).mock.calls[1]?.[0]).toBe("/api/device/http-audit?transport=lan"));
  });

  it("keeps device pages and audit data unavailable to non-admins", async () => {
    auth.user.is_admin = false;
    router.path += "?section=http";
    vi.mocked(api.get).mockResolvedValue([]);
    render(<><ReverseProxy /><DeviceConsoleAudit /></>);
    expect(await screen.findByText("No accessible virtual servers.")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("platform administrator required");
    expect(screen.queryByRole("button", { name: "Device audit log" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "HTTP request audit" })).not.toBeInTheDocument();
    expect(vi.mocked(api.get).mock.calls.every(([path]) => !path.startsWith("/api/device/"))).toBe(true);
  });
});
