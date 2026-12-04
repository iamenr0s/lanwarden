import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { BarList, LineChart } from "./charts";

describe("BarList", () => {
  it("scales bars against the largest value and prints the numbers", () => {
    const { container } = render(
      <BarList
        items={[
          { label: "camera", value: 4 },
          { label: "Unclassified", value: 1 },
        ]}
      />,
    );
    const bars = [...container.querySelectorAll<HTMLElement>("li > div:last-child > div")];
    expect(bars.map((b) => b.style.width)).toEqual(["100%", "25%"]);
    expect(screen.getByText("4")).toBeTruthy();
  });

  it("shows an empty state", () => {
    render(<BarList items={[]} />);
    expect(screen.getByText("No devices yet.")).toBeTruthy();
  });
});

describe("LineChart", () => {
  const points = [
    { time: "2026-01-10T00:00:00Z", online: 2, total: 5 },
    { time: "2026-01-10T12:00:00Z", online: 4, total: 5 },
    { time: "2026-01-11T00:00:00Z", online: 3, total: 6 },
  ];

  it("labels itself with the latest values and range", () => {
    render(<LineChart points={points} range="7d" />);
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("Devices online over the last 7 days: 3 online now, 6 known");
  });

  it.each([
    ["24h", "24 hours"],
    ["7d", "7 days"],
    ["30d", "30 days"],
  ])("names the %s range", (range, text) => {
    render(<LineChart points={points} range={range} />);
    expect(screen.getByRole("img").getAttribute("aria-label")).toContain(text);
  });

  it("has a hover title per point", () => {
    const { container } = render(<LineChart points={points} range="24h" />);
    expect(container.querySelectorAll("circle title")).toHaveLength(3);
  });

  it("copes with no data", () => {
    render(<LineChart points={[]} range="24h" />);
    expect(screen.getByRole("img").getAttribute("aria-label")).toContain("0 online now, 0 known");
  });

  it("uses a coarser y-axis step for larger fleets", () => {
    const big = points.map((p) => ({ ...p, online: p.online * 60, total: p.total * 60 }));
    const { container } = render(<LineChart points={big} range="7d" />);
    const ticks = [...container.querySelectorAll("text")].map((t) => t.textContent).filter((t) => /^\d+$/.test(t ?? ""));
    expect(ticks.length).toBeLessThanOrEqual(7);
  });
});
