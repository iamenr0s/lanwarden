import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { api } from "../api/client";
import Logo from "./Logo";
import InsecureNotice from "./InsecureNotice";
import { useAuth } from "../hooks/auth";
import { Theme, useTheme } from "../hooks/useTheme";

// A global Network page is not planned yet; per-device network history lives on the device page.
const NAV = [
  { to: "/", label: "Dashboard", end: true },
  { to: "/devices", label: "Devices" },
  { to: "/events", label: "Events" },
  { to: "/adguard", label: "AdGuard" },
  { to: "/notifications", label: "Notifications" },
  { to: "/settings", label: "Settings" },
];

export default function Layout() {
  const { auth, refresh } = useAuth();
  const [open, setOpen] = useState(false);
  const [theme, setTheme] = useTheme();
  const [hidden, setHidden] = useState(() => {
    try {
      return sessionStorage.getItem("ga-insecure-dismissed") === "1";
    } catch {
      return false;
    }
  });
  const dismiss = () => {
    setHidden(true);
    try {
      sessionStorage.setItem("ga-insecure-dismissed", "1");
    } catch {
      /* storage unavailable */
    }
  };

  const logout = async () => {
    await api("/auth/logout", { method: "POST" });
    await refresh();
  };

  const linkCls = ({ isActive }: { isActive: boolean }) =>
    `flex h-8 items-center rounded-md px-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-branch ${
      isActive ? "bg-accent font-medium text-foreground" : "text-muted-foreground hover:bg-accent hover:text-foreground"
    }`;

  // Shell matches BranchOps: a quiet sidebar for places, a 48px header for global controls.
  return (
    <div className="flex min-h-dvh flex-col md:h-dvh md:flex-row md:overflow-hidden">
      <aside
        className={`${open ? "flex" : "hidden"} fixed inset-x-0 top-12 bottom-0 z-20 flex-col bg-sidebar md:static md:flex md:w-60 md:shrink-0 md:border-r`}
        aria-label="Sidebar"
      >
        <div className="hidden h-12 items-center gap-2 px-3 text-sm font-semibold md:flex">
          <Logo size={24} />
          LanWarden
        </div>
        <nav className="flex flex-1 flex-col gap-0.5 overflow-y-auto p-2" aria-label="Main">
          {NAV.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.end} className={linkCls} onClick={() => setOpen(false)}>
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="flex items-center gap-2 border-t p-2 pl-3 text-xs text-muted-foreground">
          <span className="min-w-0 truncate">Signed in as {auth.username}</span>
          <button
            onClick={logout}
            className="ml-auto h-7 shrink-0 rounded-md px-2 text-xs hover:bg-accent hover:text-foreground focus:outline-hidden focus-visible:ring-2 focus-visible:ring-branch"
          >
            Sign out
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-12 shrink-0 items-center gap-2 border-b px-3">
          <span className="flex items-center gap-2 text-sm font-semibold md:hidden"><Logo size={24} />LanWarden</span>
          <label className="ml-auto flex items-center gap-2 text-xs text-muted-foreground">
            Theme
            <select
              value={theme}
              onChange={(e) => setTheme(e.target.value as Theme)}
              className="h-8 rounded-md border border-input bg-transparent px-2 text-sm text-foreground focus:outline-hidden focus-visible:ring-2 focus-visible:ring-branch dark:bg-input/30"
            >
              <option value="dark">Dark</option>
              <option value="light">Light</option>
              <option value="system">System</option>
            </select>
          </label>
          <button
            aria-label="Toggle navigation"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
            className="h-8 rounded-md border border-input px-3 text-sm hover:bg-accent focus:outline-hidden focus-visible:ring-2 focus-visible:ring-branch md:hidden"
          >
            Menu
          </button>
        </header>
        <main className="min-h-0 flex-1 p-4 md:overflow-y-auto">
          {auth.insecure_transport && !hidden && <div className="mb-4"><InsecureNotice onDismiss={dismiss} /></div>}
          <Outlet />
        </main>
      </div>
    </div>
  );
}
