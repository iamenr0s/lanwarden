import { type ReactNode, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { qs } from "../api/client";
import AdGuardCard from "../components/AdGuardCard";
import { BarList, COLORS, LineChart } from "../components/charts";
import ScanCard from "../components/ScanCard";
import { StatusBadge } from "../components/StatusBadge";
import { Card, ErrorBox, Loading } from "../components/ui";
import { useApi } from "../hooks/useApi";
import { eventLabel, timeAgo } from "../lib/format";
import type { DashboardData, Device, DeviceEvent, Page, Status } from "../types";

const REFRESH_MS = 30_000;
const RANGES = [
  { id: "24h", label: "24 hours" },
  { id: "7d", label: "7 days" },
  { id: "30d", label: "30 days" },
] as const;

type Tone = "online" | "offline" | "warn" | "down" | "idle";
const TONE_DOT: Record<Tone, string> = {
  online: "border-online bg-online",
  offline: "border-offline bg-offline",
  warn: "border-warn bg-warn",
  down: "border-down bg-down",
  idle: "border-offline",
};
const TONE_TEXT: Record<Tone, string> = { online: "text-online", offline: "", warn: "text-warn", down: "text-down", idle: "" };
const hit = "rounded-md outline-none transition-colors hover:bg-accent focus-visible:ring-2 focus-visible:ring-branch";

/** One stop in the summary band: a status dot, the count, the label. Attention stops colour their count when non-zero. */
function Stop({ label, value, tone, to, emphasise = false }: { label: string; value: number; tone: Tone; to: string; emphasise?: boolean }) {
  return (
    <Link to={to} aria-label={`${label}: ${value}`} className={`${hit} flex min-w-0 flex-1 flex-col gap-1 px-1.5 pt-1.5 pb-1`}>
      <span aria-hidden className={`size-2.5 rounded-full border-2 ${value === 0 ? "border-border" : TONE_DOT[tone]}`} />
      <span className={`text-xl leading-none font-semibold tabular-nums ${emphasise && value > 0 ? TONE_TEXT[tone] : ""}`}>{value}</span>
      <span className="text-xs leading-tight text-muted-foreground">{label}</span>
    </Link>
  );
}

/** The share of the fleet in each presence state, as one thin bar under the presence stops. */
function PresenceBar({ parts }: { parts: { label: string; value: number; color: string }[] }) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  const summary = total === 0 ? "No devices" : parts.map((p) => `${p.value} ${p.label.toLowerCase()}`).join(", ");
  return (
    <div role="img" aria-label={summary} className="mx-1.5 flex h-1 overflow-hidden rounded-full bg-muted">
      {total > 0 && parts.map((p) => <span key={p.label} style={{ width: `${(p.value / total) * 100}%`, background: p.color }} />)}
    </div>
  );
}

function Group({ caption, children, className = "" }: { caption: string; children: ReactNode; className?: string }) {
  return (
    <div role="group" aria-label={caption} className={`flex min-w-0 flex-col gap-0.5 ${className}`}>
      <span className="px-1.5 text-xs font-medium">{caption}</span>
      {children}
    </div>
  );
}

function Empty({ children }: { children: string }) {
  return <p className="text-sm text-muted-foreground">{children}</p>;
}

function DeviceRow({ d, when }: { d: Device; when: string | null }) {
  return (
    <li className="flex items-center justify-between gap-3 py-2 text-sm">
      <Link to={`/devices/${d.id}`} className="min-w-0 truncate font-medium hover:underline">
        {d.display_name}
      </Link>
      <span className="flex shrink-0 items-center gap-2">
        <span className="text-muted-foreground">{timeAgo(when)}</span>
        <StatusBadge device={d} />
      </span>
    </li>
  );
}

export default function Dashboard() {
  const [range, setRange] = useState<(typeof RANGES)[number]["id"]>("24h");
  const status = useApi<Status>("/status");
  const board = useApi<DashboardData>(`/dashboard?range=${range}`);
  const recent = useApi<Page<Device>>(`/devices${qs({ sort: "first_seen", order: "desc", limit: 6 })}`);
  const events = useApi<Page<DeviceEvent>>(`/events${qs({ limit: 8 })}`);

  const refreshAll = () => {
    status.reload();
    board.reload();
    recent.reload();
    events.reload();
  };

  // A monitoring screen should stay current: refresh while the tab is visible.
  useEffect(() => {
    const t = setInterval(() => {
      if (document.visibilityState === "visible") refreshAll();
    }, REFRESH_MS);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (status.error) return <ErrorBox message={status.error} />;
  if (!status.data) return <Loading />;
  const d = status.data.devices;
  const neverSeen = Math.max(0, d.total - d.online - d.offline);

  return (
    <div className="space-y-4">
      <h1 className="text-base font-semibold">Dashboard</h1>

      <div className="flex flex-col gap-2 rounded-lg border bg-card p-2 lg:flex-row lg:items-stretch lg:gap-3">
        <Link to="/devices" aria-label={`Total devices: ${d.total}`} className={`${hit} flex shrink-0 items-baseline gap-2 px-2 py-1 lg:flex-col lg:items-start lg:justify-end lg:gap-1`}>
          <span className="text-3xl leading-none font-bold tabular-nums">{d.total}</span>
          <span className="text-xs text-muted-foreground">Total devices</span>
        </Link>
        <Group caption="On the network" className="border-t pt-2 lg:flex-[3] lg:border-t-0 lg:border-l lg:pt-0 lg:pl-3">
          <div className="flex">
            <Stop label="Online" value={d.online} tone="online" to="/devices?online=true" />
            <Stop label="Offline" value={d.offline} tone="offline" to="/devices?online=false" />
            <Stop label="Not seen yet" value={neverSeen} tone="idle" to="/devices" />
          </div>
          <PresenceBar
            parts={[
              { label: "Online", value: d.online, color: COLORS.online },
              { label: "Offline", value: d.offline, color: COLORS.offline },
              { label: "Not seen yet", value: neverSeen, color: COLORS.idle },
            ]}
          />
        </Group>
        <Group caption="Needs attention" className="border-t pt-2 lg:flex-[3] lg:border-t-0 lg:border-l lg:pt-0 lg:pl-3">
          <div className="flex">
            <Stop label="New or unknown" value={d.unknown} tone="warn" to="/devices?known=false" emphasise />
            <Stop label="Anomalies, 7 days" value={status.data.anomalies_7d} tone="warn" to="/events?event_type=DEVICE_ANOMALY" emphasise />
            <Stop label="Always-connected down" value={d.always_connected_down} tone="down" to="/devices?always_connected=true&online=false" emphasise />
          </div>
        </Group>
      </div>

      {d.total === 0 && (
        <Card>
          <p className="text-sm">
            <span className="font-medium">No devices yet.</span>{" "}
            <span className="text-muted-foreground">
              Press <em>Scan now</em> below. If nothing is found, choose the network to scan in{" "}
              <Link to="/settings" className="text-branch hover:underline">Settings</Link>.
            </span>
          </p>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Devices over time" className="lg:col-span-2">
          <div role="group" aria-label="Time range" className="mb-3 flex flex-wrap items-center gap-2">
            <span className="inline-flex rounded-md border p-0.5">
              {RANGES.map((r) => (
                <button
                  key={r.id}
                  aria-pressed={range === r.id}
                  onClick={() => setRange(r.id)}
                  className={`h-7 rounded-sm px-2.5 text-xs outline-none focus-visible:ring-2 focus-visible:ring-branch ${
                    range === r.id ? "bg-accent font-medium text-foreground" : "text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {r.label}
                </button>
              ))}
            </span>
            <span className="ml-auto flex items-center gap-4 text-xs text-muted-foreground">
              <span className="flex items-center gap-1.5"><span className="inline-block h-0.5 w-4" style={{ background: COLORS.online }} />online</span>
              <span className="flex items-center gap-1.5"><span className="inline-block w-4 border-t border-dashed" style={{ borderColor: COLORS.offline }} />known</span>
            </span>
          </div>
          {board.error && <ErrorBox message={board.error} />}
          {board.data ? <div className="text-foreground"><LineChart points={board.data.series} range={range} /></div> : <Loading />}
          <p className="mt-2 text-xs text-muted-foreground">History starts when LanWarden began recording.</p>
        </Card>
        <Card title="Device types">
          {board.data ? <BarList items={board.data.type_distribution.map((t) => ({ label: t.type, value: t.count }))} /> : <Loading />}
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <ScanCard onFinished={refreshAll} />
        <AdGuardCard />
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Recently discovered">
          {recent.data?.items.length ? (
            <ul className="divide-y divide-border">
              {recent.data.items.map((x) => <DeviceRow key={x.id} d={x} when={x.first_seen} />)}
            </ul>
          ) : <Empty>Nothing yet.</Empty>}
        </Card>

        <Card title="Recently disconnected">
          {board.data?.recently_disconnected.length ? (
            <ul className="divide-y divide-border">
              {board.data.recently_disconnected.map((x) => <DeviceRow key={x.id} d={x} when={x.last_disconnection} />)}
            </ul>
          ) : <Empty>No device has gone offline.</Empty>}
        </Card>

        <Card title="Recent events">
          {events.data?.items.length ? (
            <ul className="divide-y divide-border">
              {events.data.items.map((e) => (
                <li key={e.id} className="flex items-center justify-between gap-3 py-2 text-sm">
                  <span className="min-w-0 truncate">
                    <span className="font-medium">{eventLabel(e.event_type)}</span>
                    {e.device_name && <span className="text-muted-foreground"> · {e.device_name}</span>}
                  </span>
                  <span className="shrink-0 text-muted-foreground">{timeAgo(e.timestamp)}</span>
                </li>
              ))}
            </ul>
          ) : <Empty>No events recorded.</Empty>}
        </Card>
      </div>
    </div>
  );
}
