import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, render } from "@testing-library/react";
import { api, ApiError } from "@/api/client";
import { ServerAuditStatistics } from "./ServerAuditStatistics";
vi.mock("@/api/client", async original => {
  const actual = await original<typeof import("@/api/client")>();
  return { ...actual, api: { get: vi.fn() } };
});
const get = vi.mocked(api.get);
const event = { id: "one", timestamp: "2026-12-08T08:30:00Z", action: "edgez_tool_execution",
  tool: "list-invoices", actor: "service@ci.invalid", outcome: "success", duration_ms: 12.5 };
const result = { statistics: { total_executions: 13, successful_executions: 10, failed_executions: 3,
  avg_response_time: 2.3 / 13, last_execution_time: event.timestamp }, events: [event], next_cursor: null,
  audit_enabled: true, audit_retention_days: 30 };
describe("ServerAuditStatistics", () => {
  beforeEach(() => { get.mockReset(); });
  it("shows retained totals and safe execution metadata with the identity boundary", async () => {
    get.mockResolvedValue(result);
    render(<ServerAuditStatistics serverId="server-a" />);
    expect(await screen.findByText("76.9%")).toBeInTheDocument();
    expect(screen.getByText("176.9 ms")).toBeInTheDocument();
    expect(screen.getByText("list-invoices")).toBeInTheDocument();
    expect(screen.getByText(/does not identify the ERP OAuth user/)).toBeInTheDocument();
    expect(get.mock.calls[0][0]).toContain("/servers/server-a/audit-statistics?");
  });
  it("paginates without duplicate events and refreshes the selected period", async () => {
    get.mockResolvedValueOnce({ ...result, next_cursor: { before: event.timestamp, before_id: "one" } })
      .mockResolvedValueOnce({ ...result, events: [event, { ...event, id: "two", tool: "second-read" }] })
      .mockResolvedValue({ ...result, events: [] });
    render(<ServerAuditStatistics serverId="server-a" />);
    fireEvent.click(await screen.findByRole("button", { name: "Load older events" }));
    expect(await screen.findByText("second-read")).toBeInTheDocument();
    expect(screen.getAllByText("list-invoices")).toHaveLength(1);
    expect(get.mock.calls[1][0]).toContain("before_id=one");
    fireEvent.change(screen.getByRole("combobox", { name: "Audit period" }), { target: { value: "1" } });
    await waitFor(() => expect(get.mock.calls[get.mock.calls.length - 1]?.[0]).toContain("days=1"));
    expect(await screen.findByText(/No audit events in this period/)).toBeInTheDocument();
  });
  it("shows permission denial without treating it as empty history", async () => {
    get.mockRejectedValue(new ApiError(403, null, "denied"));
    render(<ServerAuditStatistics serverId="server-a" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("do not have permission");
    expect(screen.queryByText(/No audit events/)).not.toBeInTheDocument();
  });
  it("does not invent a success rate for an empty server", async () => {
    get.mockResolvedValue({ ...result, statistics: { ...result.statistics, total_executions: 0,
      successful_executions: 0, failed_executions: 0, avg_response_time: null, last_execution_time: null }, events: [] });
    render(<ServerAuditStatistics serverId="empty" />);
    expect(await screen.findByText(/No audit events/)).toBeInTheDocument();
    expect(screen.queryByText("100.0%")).not.toBeInTheDocument();
  });
});
