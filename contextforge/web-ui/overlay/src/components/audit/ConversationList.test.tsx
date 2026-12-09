import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { api, ApiError } from "@/api/client";
import { ConversationList } from "./ConversationList";
vi.mock("@/api/client", async original => ({ ...await original<typeof import("@/api/client")>(), api: { get: vi.fn() } }));
const get = vi.mocked(api.get);
const row = { id: "a".repeat(64), user_id: "gateway-user", session_id: "conversation-one", subject_id: "subject-one", source: "client_supplied_openai_metadata", requests: 2, last_request: "2026-12-08T10:00:00Z" };
const page = { conversations: [row], next_cursor: null, retention_days: 7 };
describe("ConversationList", () => {
  beforeEach(() => { get.mockReset(); });
  it("shows one user ID per conversation and opens its scoped key", async () => {
    get.mockResolvedValue(page); const select = vi.fn(); render(<ConversationList server="server-a" select={select} />);
    fireEvent.click(await screen.findByRole("button", { name: "Open conversation conversation-one" }));
    expect(select).toHaveBeenCalledWith(row.id);
    expect(screen.getAllByText("gateway-user")).toHaveLength(1);
    expect(screen.getByText("subject-one")).toBeInTheDocument();
    expect(get.mock.calls[0][0]).toContain("/servers/server-a/conversations?");
  });
  it("paginates without duplicate groups and changes period", async () => {
    get.mockResolvedValueOnce({ ...page, next_cursor: { before: row.last_request, before_id: row.id } })
      .mockResolvedValueOnce({ ...page, conversations: [row, { ...row, id: "b".repeat(64), session_id: "conversation-two" }] })
      .mockResolvedValue({ ...page, conversations: [] });
    render(<ConversationList server="server-a" select={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Load older conversations" }));
    expect(await screen.findByRole("button", { name: "Open conversation conversation-two" })).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Open conversation conversation-one" })).toHaveLength(1);
    expect(get.mock.calls[1][0]).toContain("before_id=");
    fireEvent.change(screen.getByRole("combobox", { name: "Conversation period" }), { target: { value: "7" } });
    await waitFor(() => expect(get.mock.calls[get.mock.calls.length - 1][0]).toContain("days=7"));
    expect(await screen.findByText(/No conversations in this period/)).toBeInTheDocument();
  });
  it("does not render a permission error as empty history", async () => {
    get.mockRejectedValue(new ApiError(403, null, "denied")); render(<ConversationList server="server-a" select={vi.fn()} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("permission");
    expect(screen.queryByText(/No conversations in this period/)).not.toBeInTheDocument();
  });
});
