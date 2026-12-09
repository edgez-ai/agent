import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { api, ApiError } from "@/api/client";
import { Audit } from "./Audit";
const router = vi.hoisted(() => ({ path: "/app/audit?server=a", navigate: vi.fn() }));
vi.mock("@/router", () => ({ useRouter: () => router }));
vi.mock("@/api/client", async original => ({ ...await original<typeof import("@/api/client")>(), api: { get: vi.fn() } }));
const get = vi.mocked(api.get);
const start = "2026-12-08T10:00:00Z";
const transaction = { policy_events: [{ time: "2026-12-08T10:00:00Z", stage: "post", decision: "mask", rule_id: "required_fields", policy_version: "finance-1", mask_counts: { bank: 2, email: 1 }, model: "qwen3:1.7b", duration_ms: 12 }], trace_id: "trace-one", name: "POST virtual-server request", start_time: start,
  end_time: start, duration_ms: 12, http_duration_ms: 1, state: "ok", http_method: "POST", http_status: 200,
  user_id: "gateway-user-123", tools: ["list-invoices"] };
const page = { transactions: [transaction], next_cursor: null, total_matching: 1, retention_days: 7,
  statistics: { total_executions: 4, successful_executions: 3, failed_executions: 1, avg_response_time: 0.012 } };
describe("Audit", () => {
  beforeEach(() => { get.mockReset(); router.navigate.mockReset(); router.path = "/app/audit?server=a"; });
  function catalogue() { get.mockResolvedValueOnce({ servers: [{ id: "a", name: "Finance" }] }); }
  it("lists MCP requests, searches metadata and opens a stable trace URL", async () => {
    catalogue(); get.mockResolvedValue(page); render(<Audit />);
    expect(await screen.findByText("75.0%")).toBeInTheDocument();
    expect(screen.getByText("list-invoices")).toBeInTheDocument();
    expect(screen.getByText("gateway-user-123")).toBeInTheDocument();
    fireEvent.change(screen.getByRole("textbox", { name: "Trace ID or tool" }), { target: { value: "list-invoices" } });
    fireEvent.click(screen.getByRole("button", { name: "Search" }));
    await waitFor(() => expect(get.mock.calls[get.mock.calls.length - 1]?.[0]).toContain("q=list-invoices"));
    fireEvent.click(await screen.findByRole("button", { name: "Open trace trace-one" }));
    expect(router.navigate).toHaveBeenCalledWith("/app/audit?server=a&trace=trace-one");
  });
  it("resolves deep-linked detail and parent/child metadata without financial contents", async () => {
    router.path += "&trace=trace-one"; catalogue();
    get.mockResolvedValue({ transaction, truncated: false, scope: "Gateway capture only", spans: [
      { span_id: "root", parent_span_id: null, name: "http.request", kind: "server", service: "ContextForge", start_time: start, end_time: start, duration_ms: 1, state: "ok", tool: null },
      { span_id: "upstream", parent_span_id: "root", name: "upstream.request", kind: "client", service: "ERP / REST upstream", start_time: start, end_time: start, duration_ms: 10, state: "ok", tool: null }] });
    render(<Audit />);
    fireEvent.click(await screen.findByRole("button", { name: "Inspect span upstream.request" }));
    expect(screen.getByRole("complementary", { name: "Span details" })).toHaveTextContent("Parent span IDroot");
    expect(get.mock.calls[get.mock.calls.length - 1]?.[0]).toBe("/servers/a/transactions/trace-one");
    expect(screen.getByText(/User ID: gateway-user-123/)).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Finance policy decisions" })).toHaveTextContent("bank: 2, email: 1");
    fireEvent.click(screen.getByRole("button", { name: "Configure finance policy" }));
    expect(router.navigate).toHaveBeenCalledWith("/app/plugins?search=EdgeZFinancePolicy");
    fireEvent.click(screen.getByRole("button", { name: "Back to transactions" }));
    expect(router.navigate).toHaveBeenCalledWith("/app/audit?server=a");
  });
  it("does not fall back to another server for an unauthorized deep link", async () => {
    router.path = "/app/audit?server=foreign"; catalogue(); render(<Audit />);
    expect(await screen.findByRole("alert")).toHaveTextContent("outside your access");
    expect(get).toHaveBeenCalledTimes(1);
  });
  it("distinguishes permission denial from an empty transaction list", async () => {
    catalogue(); get.mockRejectedValue(new ApiError(403, null, "denied")); render(<Audit />);
    expect(await screen.findByRole("alert")).toHaveTextContent("permission");
    expect(screen.queryByText(/No traced MCP requests/)).not.toBeInTheDocument();
  });
  it("links the conversation view and preserves grouped drill-down URLs", async () => {
    const group = { id: "a".repeat(64), user_id: "gateway-user-123", session_id: "session-one", subject_id: "subject-one", source: "client_supplied_openai_metadata" };
    router.path += "&conversation=" + group.id; catalogue();
    get.mockResolvedValue({ ...page, conversation: group, transactions: [{ ...transaction, conversation: group }] });
    render(<Audit />);
    expect(await screen.findByRole("complementary", { name: "Conversation metadata" })).toHaveTextContent("subject-one");
    expect(screen.getAllByText("gateway-user-123")).toHaveLength(1);
    expect(get.mock.calls[get.mock.calls.length - 1][0]).toContain("conversation=" + group.id);
    fireEvent.click(screen.getByRole("button", { name: "Open trace trace-one" }));
    expect(router.navigate).toHaveBeenCalledWith("/app/audit?server=a&trace=trace-one&conversation=" + group.id);
    fireEvent.click(screen.getByRole("button", { name: "Conversations" }));
    expect(router.navigate).toHaveBeenCalledWith("/app/audit?server=a&view=conversations");
  });

});


it("explains a legacy model rejection without inventing a reason", async () => {
 router.path="/app/audit?server=a&trace=trace-one";get.mockReset();
 get.mockResolvedValueOnce({servers:[{id:"a",name:"Finance"}]}).mockResolvedValue({transaction:{...transaction,policy_events:[{...transaction.policy_events[0],decision:"reject",rule_id:"model_rejected"}]},truncated:false,spans:[]});
 render(<Audit/>);
 expect(await screen.findByText("Legacy event: model category was not recorded")).toBeInTheDocument();
});
