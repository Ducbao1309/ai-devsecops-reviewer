"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  ArrowRight,
  DollarSign,
  FolderGit2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { apiFetch, QuotaStatus, RepoItem, ScanItem } from "@/lib/api";

function scoreColor(score: number | null) {
  if (score === null) return "text-slate-400";
  if (score >= 85) return "text-emerald-400";
  if (score >= 60) return "text-amber-300";
  return "text-rose-400";
}

export default function OverviewPage() {
  const [repos, setRepos] = useState<RepoItem[]>([]);
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [quota, setQuota] = useState<QuotaStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function loadDashboard() {
    setLoading(true);
    setError(null);
    try {
      const [r, s, q] = await Promise.all([
        apiFetch<RepoItem[]>("/api/v1/repositories"),
        apiFetch<ScanItem[]>("/api/v1/scans?limit=10"),
        apiFetch<QuotaStatus>("/api/v1/auth/quota").catch(() => null),
      ]);
      setRepos(r);
      setScans(s);
      setQuota(q);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load DevSecOps data");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDashboard();
  }, []);

  const avgScore =
    scans.length > 0
      ? (scans.reduce((acc, s) => acc + s.security_score, 0) / scans.length).toFixed(1)
      : "-";
  const totalCriticalHigh = scans.reduce(
    (acc, s) => acc + s.critical_count + s.high_count,
    0
  );
  const totalAiCost = scans.reduce((acc, s) => acc + s.ai_cost_usd, 0);

  const cards = [
    {
      label: "Tracked Repositories",
      value: repos.length.toString(),
      sub: "Tenant-isolated workspaces",
      icon: FolderGit2,
      accent: "text-indigo-300 bg-indigo-500/15 border-indigo-400/25",
    },
    {
      label: "Average Security Score",
      value: avgScore === "-" ? "-" : `${avgScore}/100`,
      sub: `${scans.length} recent PR scans`,
      icon: ShieldCheck,
      accent: "text-emerald-300 bg-emerald-500/15 border-emerald-400/25",
    },
    {
      label: "Critical / High Findings",
      value: totalCriticalHigh.toString(),
      sub: "Semgrep, Trivy & Hadolint",
      icon: ShieldAlert,
      accent: "text-rose-300 bg-rose-500/15 border-rose-400/25",
    },
    {
      label: "AegisGate AI Spend",
      value: `$${totalAiCost.toFixed(6)}`,
      sub: "Routed via AegisGate Proxy",
      icon: DollarSign,
      accent: "text-cyan-300 bg-cyan-500/15 border-cyan-400/25",
    },
  ];

  return (
    <div className="space-y-8 max-w-6xl">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-1.5 rounded-full border border-indigo-400/25 bg-indigo-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-300 mb-2">
            <ShieldCheck className="h-3 w-3" /> Security Posture Console
          </div>
          <h1 className="text-3xl font-bold tracking-tight text-white">
            Repository Security Overview
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Per-repository security scores, PR scan telemetry, and AegisGate AI review spend.
          </p>
        </div>
        <button
          onClick={loadDashboard}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-xl border border-indigo-300/15 bg-white/[0.04] px-4 py-2 text-sm font-medium text-slate-200 hover:bg-white/[0.08] transition"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-4 text-sm text-amber-200">
          {error}. Ensure the AegisDevSecOps API service is running.
        </div>
      )}

      {quota && (
        <div
          className={`rounded-2xl border p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 ${
            quota.quota_exceeded
              ? "border-rose-500/45 bg-rose-500/10 text-rose-100"
              : quota.warning_banner
                ? "border-amber-500/35 bg-amber-500/10 text-amber-100"
                : "soc-card text-slate-200"
          }`}
        >
          <div className="space-y-1 text-xs sm:text-sm">
            <div className="font-semibold flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-cyan-400" />
              Plan: <span className="uppercase text-indigo-300">{quota.plan}</span> · Repositories{" "}
              <span className="tabular-nums font-mono">{quota.repos_used}/{quota.max_repos}</span> · PR Scans{" "}
              <span className="tabular-nums font-mono">{quota.monthly_prs_used}/{quota.max_monthly_prs}</span>
            </div>
            {quota.upgrade_cta ? (
              <div className="text-xs opacity-90">{quota.upgrade_cta}</div>
            ) : (
              <div className="text-xs text-slate-400">
                Free tier enforces 2 repositories and 20 PR scans/month before Pro upgrade.
              </div>
            )}
          </div>
          <Link
            href="/settings"
            className="shrink-0 rounded-xl border border-cyan-400/35 bg-cyan-500/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 transition"
          >
            {quota.quota_exceeded ? "Upgrade Plan (Pro)" : "Manage Policies"}
          </Link>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="soc-card rounded-2xl p-5 flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  {c.label}
                </div>
                <div className="mt-2.5 text-2xl font-bold text-white tabular-nums tracking-tight truncate">
                  {c.value}
                </div>
                <div className="mt-1.5 text-xs text-slate-400">{c.sub}</div>
              </div>
              <div className={`h-9 w-9 rounded-xl border flex items-center justify-center shrink-0 ${c.accent}`}>
                <Icon className="h-4 w-4" />
              </div>
            </div>
          );
        })}
      </div>

      <div>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
            Repositories &amp; Alert Policies
          </h2>
          <Link
            href="/settings"
            className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1"
          >
            Configure Rules &amp; Alerts <ArrowRight className="h-3 w-3" />
          </Link>
        </div>
        {repos.length === 0 ? (
          <div className="soc-card rounded-2xl p-8 text-center text-sm text-slate-400">
            No repositories scanned under this tenant yet. Run a scan in{" "}
            <Link href="/scans" className="text-cyan-400 underline font-medium">
              PR Scans &amp; AI
            </Link>
            !
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {repos.map((r) => (
              <div key={r.id} className="soc-card rounded-2xl p-5 flex items-center justify-between gap-4">
                <div className="space-y-2 min-w-0">
                  <div className="font-mono text-sm font-semibold text-white flex items-center gap-2 truncate">
                    {r.latest_security_score !== null && r.latest_security_score >= 75 ? (
                      <ShieldCheck className="h-4 w-4 text-emerald-400 shrink-0" />
                    ) : (
                      <ShieldAlert className="h-4 w-4 text-amber-400 shrink-0" />
                    )}
                    <span className="truncate">{r.full_name}</span>
                  </div>
                  <div className="flex flex-wrap gap-1.5 text-[11px]">
                    {r.enabled_scanners.map((sc) => (
                      <span
                        key={sc}
                        className="rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-0.5 font-mono text-slate-300"
                      >
                        {sc}
                      </span>
                    ))}
                    <span className="rounded-full border border-cyan-400/25 bg-cyan-500/10 px-2.5 py-0.5 text-cyan-300">
                      Alert &lt; {r.min_score_alert}
                    </span>
                  </div>
                  <div className="text-xs text-slate-400">
                    {r.scans_count} scans · Channels:{" "}
                    {[
                      r.slack_configured && "Slack",
                      r.discord_configured && "Discord",
                      r.telegram_configured && "Telegram",
                    ]
                      .filter(Boolean)
                      .join(", ") || "None"}
                  </div>
                </div>
                <div className="text-right shrink-0">
                  <div className={`text-3xl font-bold tabular-nums ${scoreColor(r.latest_security_score)}`}>
                    {r.latest_security_score !== null ? `${r.latest_security_score}` : "-"}
                  </div>
                  <div className="text-[10px] font-mono text-slate-500">/ 100</div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="soc-card rounded-2xl overflow-hidden">
        <div className="border-b border-indigo-300/10 px-6 py-4 font-semibold text-sm flex justify-between items-center text-white">
          <span>Recent Pull Request Scans</span>
          <Link href="/scans" className="text-xs font-semibold text-cyan-400 hover:text-cyan-300">
            Open Scanner Workbench &rarr;
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-black/30 text-[11px] font-semibold uppercase tracking-wider text-slate-400 border-b border-indigo-300/10">
              <tr>
                <th className="px-6 py-3">Repository / PR</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Findings</th>
                <th className="px-4 py-3">AI Review (AegisGate)</th>
                <th className="px-6 py-3 text-right">Duration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {scans.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-6 py-10 text-center text-slate-500 text-sm">
                    No PR scans recorded yet.
                  </td>
                </tr>
              ) : (
                scans.map((s) => (
                  <tr key={s.id} className="hover:bg-white/[0.03] transition">
                    <td className="px-6 py-3.5">
                      <div className="font-mono text-xs font-semibold text-white">
                        {s.repository} #{s.pr_number}
                      </div>
                      <div className="text-xs text-slate-400 mt-0.5">{s.pr_title}</div>
                    </td>
                    <td className={`px-4 py-3.5 font-bold tabular-nums ${scoreColor(s.security_score)}`}>
                      {s.security_score}
                    </td>
                    <td className="px-4 py-3.5 text-xs font-mono">
                      <span className="text-rose-300 font-semibold">{s.critical_count} CRIT</span> ·{" "}
                      <span className="text-amber-300">{s.high_count} HIGH</span> ·{" "}
                      <span className="text-slate-400">{s.medium_count + s.low_count} MED/LOW</span>
                    </td>
                    <td className="px-4 py-3.5 text-xs">
                      <span className="rounded-full border border-cyan-400/25 bg-cyan-500/10 px-2.5 py-0.5 text-cyan-300 font-mono">
                        {s.ai_provider || s.ai_review_status}
                      </span>{" "}
                      <span className="text-slate-400 ml-1 font-mono tabular-nums">
                        ${s.ai_cost_usd.toFixed(6)}
                      </span>
                    </td>
                    <td className="px-6 py-3.5 text-xs text-slate-400 text-right font-mono tabular-nums">
                      {s.duration_ms} ms
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
