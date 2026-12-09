import { describe, expect, it, vi } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { spanTree, TraceWaterfall, type TraceSpan } from "./TraceWaterfall";
const start = "2026-12-08T10:00:00Z";
const span = (id: string, parent: string | null): TraceSpan => ({ span_id: id, parent_span_id: parent,
  name: id, kind: "internal", service: "ContextForge", start_time: start,
  end_time: "2026-12-08T10:00:00.010Z", duration_ms: 10, state: "ok", tool: null });
describe("TraceWaterfall", () => {
  it("orders actual parents before children and retains orphan and cyclic spans once", () => {
    const tree = spanTree([span("upstream", "tool"), span("tool", "root"), span("root", null),
      span("orphan", "missing"), span("cycle-a", "cycle-b"), span("cycle-b", "cycle-a"), span("tool", "root")]);
    expect(tree.map(row => row.span.span_id)).toEqual(["root", "tool", "upstream", "orphan", "cycle-a", "cycle-b"]);
    expect(tree.slice(0, 3).map(row => row.depth)).toEqual([0, 1, 2]);
    expect(tree.find(row => row.span.span_id === "orphan")?.detached).toBe(true);
  });
  it("shows recorded timings and selects the real span", () => {
    const select = vi.fn(); const root = span("http.request", null);
    render(<TraceWaterfall spans={[root]} start={start} duration={10} onSelect={select} />);
    expect(screen.getByText("10.0 ms · ok")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Inspect span http.request" }));
    expect(select).toHaveBeenCalledWith(root);
  });
});
