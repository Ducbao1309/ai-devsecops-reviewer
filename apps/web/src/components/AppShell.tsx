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
      <aside className="w-64 shrink-0 border-r border-indigo-300/10 bg-[#090d18]/90 backdrop-blur-xl p-5 flex flex-col justify-between">
        <div>
          <Link href="/" className="mb-8 flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-indigo-500 to-cyan-500 text-white shadow-lg shadow-indigo-500/25">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="font-bold tracking-tight text-white text-[15px] leading-none">
                Aegis<span className="text-cyan-400">DevSecOps</span>
              </div>
              <div className="text-[11px] text-slate-400 mt-1 font-medium">
                PR Security Console
              </div>
            </div>
          </Link>

          <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500 px-3 mb-2">
            Security Ops
          </div>
          <nav className="space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = pathname === item.href;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`relative flex items-center gap-3 rounded-xl px-3 py-2.5 text-sm font-medium transition ${
                    active
                      ? "bg-gradient-to-r from-indigo-500/20 to-cyan-500/10 text-cyan-200 border border-indigo-400/30"
                      : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-100 border border-transparent"
                  }`}
                >
                  {active && (
                    <span className="absolute left-0 top-2.5 bottom-2.5 w-0.5 rounded-full bg-cyan-400" />
                  )}
                  <Icon className="h-4 w-4" />
                  {item.label}
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="space-y-3">
          {user && (
            <div className="rounded-xl border border-indigo-300/10 bg-black/30 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <UserCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                  <div className="truncate font-semibold text-white">{user.username}</div>
                </div>
                <button
                  onClick={handleLogout}
                  title="Sign out"
                  className="rounded-lg p-1 text-slate-400 hover:bg-rose-500/15 hover:text-rose-400 transition"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              </div>
              <div className="mt-1.5 text-[11px] text-slate-400 flex items-center justify-between">
                <span>{user.auth_mode}</span>
                <span className="uppercase font-mono text-[10px] px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300">
                  {(user.plan || "free").toUpperCase()}
                </span>
              </div>
            </div>
          )}

          <div className="rounded-xl border border-cyan-500/15 bg-cyan-500/[0.04] p-3 text-xs text-slate-400">
            <div className="font-semibold text-cyan-300 mb-1">Security Automation</div>
            <div className="text-[11px] leading-relaxed">
              Semgrep · Trivy · Hadolint + AegisGate AI Review.
            </div>
          </div>
        </div>
      </aside>

      <main className="flex-1 overflow-y-auto px-6 py-8 lg:px-10">{children}</main>
    </div>
  );
}
