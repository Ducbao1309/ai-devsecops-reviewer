"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import {
  BellRing,
  GitPullRequest,
  LayoutDashboard,
  LogOut,
  Shield,
  TerminalSquare,
  UserCheck,
} from "lucide-react";
import { clearSession, getStoredToken, getStoredUser, TenantUser } from "@/lib/api";

const NAV_ITEMS = [
  { href: "/", label: "Repo Overview", icon: LayoutDashboard },
  { href: "/scans", label: "PR Scans & AI", icon: GitPullRequest },
  { href: "/ci-analyzer", label: "CI Log Analyzer", icon: TerminalSquare },
  { href: "/settings", label: "Rules & Alerts", icon: BellRing },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [user, setUser] = useState<TenantUser | null>(null);
  const [ready, setReady] = useState(false);

  const isAuthRoute = pathname === "/login" || pathname === "/auth/callback";

  useEffect(() => {
    const token = getStoredToken();
    const storedUser = getStoredUser();
    if (!token && !isAuthRoute) {
      router.replace("/login");
      return;
    }
    setUser(storedUser);
    setReady(true);
  }, [pathname, isAuthRoute, router]);

  function handleLogout() {
    clearSession();
    setUser(null);
    router.replace("/login");
  }

  if (isAuthRoute) {
    return <div className="min-h-screen w-full">{children}</div>;
  }

  if (!ready) {
    return (
      <div className="min-h-screen w-full flex items-center justify-center text-sm text-slate-400">
        Loading workspace...
      </div>
    );
  }

  return (
    <div className="min-h-screen w-full flex">
      <aside className="w-64 shrink-0 border-r border-slate-800 bg-slate-900/60 p-5 flex flex-col justify-between">
        <div>
          <div className="mb-8 flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="font-semibold tracking-tight text-slate-100">
                AegisDevSecOps
              </div>
              <div className="text-xs text-slate-400">PR Reviewer SaaS</div>
            </div>
          </div>

          <nav className="space-y-1.5">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = pathname === item.href;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition ${
                    active
                      ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                      : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  {item.label}
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="space-y-3">
          {user && (
            <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <UserCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                  <div className="truncate font-medium text-slate-200">
                    {user.username}
                  </div>
                </div>
                <button
                  onClick={handleLogout}
                  title="Sign out"
                  className="text-slate-400 hover:text-rose-400"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              </div>
              <div className="mt-1 text-[11px] text-slate-500">
                Tenant: {user.auth_mode} · {(user.plan || "free").toUpperCase()}
              </div>
            </div>
          )}

          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs text-slate-400">
            <div className="font-medium text-slate-300 mb-1">Security Automation</div>
            <div>Semgrep · Trivy · Hadolint + AegisGate AI Review.</div>
          </div>
        </div>
      </aside>

      <main className="flex-1 overflow-y-auto p-8">{children}</main>
    </div>
  );
}
