import {
  BookOpen,
  Bug,
  Compass,
  FileText,
  History,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Plug,
  Radar,
  Settings,
  Sun,
  Target,
  X,
} from "lucide-react";
import * as React from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { Logo } from "@/components/Logo";
import { Button } from "@/components/ui/primitives";
import { useAuth } from "@/hooks/auth";
import { useTheme } from "@/hooks/theme";
import { cn } from "@/utils/format";

export const NAV = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/targets", label: "Targets", icon: Target },
  { to: "/explorer", label: "API Explorer", icon: Compass },
  { to: "/scans", label: "Scans", icon: Radar },
  { to: "/findings", label: "Vulnerabilities", icon: Bug },
  { to: "/reports", label: "Security Reports", icon: FileText },
  { to: "/history", label: "Scan History", icon: History },
  { to: "/integrations", label: "Integrations", icon: Plug },
  { to: "/settings", label: "Settings", icon: Settings },
  { to: "/docs", label: "Documentation", icon: BookOpen },
];

function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { user, logout } = useAuth();
  const { theme, setTheme } = useTheme();
  return (
    <div className="flex h-full flex-col">
      <div className="flex h-14 items-center gap-2 border-b px-4">
        <Logo className="size-7" />
        <div>
          <p className="text-sm leading-none font-semibold">APIShield</p>
          <p className="text-muted-foreground mt-0.5 text-[10px]">API security testing</p>
        </div>
      </div>
      <nav className="flex-1 space-y-0.5 overflow-y-auto p-3" aria-label="Main">
        {NAV.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              cn(
                "text-muted-foreground hover:bg-muted hover:text-foreground flex items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors",
                isActive && "bg-primary/10 text-primary hover:bg-primary/15 hover:text-primary font-medium",
              )
            }
          >
            <Icon className="size-4" />
            {label}
          </NavLink>
        ))}
      </nav>
      <div className="border-t p-3">
        <div className="mb-2 px-1">
          <p className="truncate text-xs font-medium">{user?.full_name || user?.email}</p>
          <p className="text-muted-foreground text-[11px] capitalize">{user?.role}</p>
        </div>
        <div className="flex gap-2">
          <Button
            variant="outline"
            size="sm"
            className="flex-1"
            onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
            aria-label="Toggle theme"
          >
            {theme === "dark" ? <Sun /> : <Moon />}
            {theme === "dark" ? "Light" : "Dark"}
          </Button>
          <Button variant="outline" size="sm" className="flex-1" onClick={() => void logout()}>
            <LogOut /> Sign out
          </Button>
        </div>
      </div>
    </div>
  );
}

export function AppLayout() {
  const [open, setOpen] = React.useState(false);
  const location = useLocation();
  React.useEffect(() => setOpen(false), [location.pathname]);
  return (
    <div className="flex h-full">
      <a
        href="#main"
        className="bg-primary text-primary-foreground sr-only z-50 rounded px-3 py-2 focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
      >
        Skip to content
      </a>
      <aside className="bg-card/40 hidden w-60 shrink-0 border-r lg:block">
        <Sidebar />
      </aside>
      {open ? (
        <div className="fixed inset-0 z-40 lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
          <div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
          <aside className="bg-card absolute inset-y-0 left-0 w-64 border-r">
            <Sidebar onNavigate={() => setOpen(false)} />
          </aside>
        </div>
      ) : null}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 items-center gap-3 border-b px-4 lg:hidden">
          <Button variant="ghost" size="icon" onClick={() => setOpen(!open)} aria-label="Open navigation">
            {open ? <X /> : <Menu />}
          </Button>
          <Logo className="size-6" />
          <span className="text-sm font-semibold">APIShield</span>
        </header>
        <main id="main" className="flex-1 overflow-y-auto">
          <div className="mx-auto max-w-7xl p-4 sm:p-6 lg:p-8">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
