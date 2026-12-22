"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ArrowRight, RefreshCw, ShieldAlert, ShieldCheck, Sparkles } from "lucide-react";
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
    },
    {
      label: "Average Security Score",
      value: avgScore === "-" ? "-" : `${avgScore}/100`,
      sub: `${scans.length} recent PR scans`,
    },
    {
      label: "Critical / High Findings",
      value: totalCriticalHigh.toString(),
      sub: "Flagged by Semgrep, Trivy & Hadolint",
    },
    {
      label: "AegisGate AI Spend",
      value: `$${totalAiCost.toFixed(6)}`,
      sub: "Routed via AegisGate Proxy",
    },
  ];

  return (
    <div className="space-y-8 max-w-6xl">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Repository Security Overview</h1>
          <p className="text-sm text-slate-400 mt-1">
            Per-repository security scores, PR scan telemetry, and AegisGate AI review cost.
          </p>
        </div>
        <button
          onClick={loadDashboard}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm font-medium hover:bg-slate-800"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-sm text-amber-200">
          {error}. Ensure the AegisDevSecOps API service is running.
        </div>
      )}

      {quota && (
        <div
          className={`rounded-xl border p-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 ${
            quota.quota_exceeded
              ? "border-rose-500/50 bg-rose-500/10 text-rose-100"
              : quota.warning_banner
                ? "border-amber-500/40 bg-amber-500/10 text-amber-100"
                : "border-slate-800 bg-slate-900/50 text-slate-300"
          }`}
        >
          <div className="space-y-1 text-xs sm:text-sm">
            <div className="font-semibold flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-cyan-400" />
              SaaS Plan: <span className="uppercase">{quota.plan}</span> · Repositories{" "}
              {quota.repos_used}/{quota.max_repos} · Monthly PR Scans{" "}
              {quota.monthly_prs_used}/{quota.max_monthly_prs}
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
            className="shrink-0 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
          >
            {quota.quota_exceeded ? "Upgrade Plan (Pro)" : "Manage Policies"}
          </Link>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((c) => (
          <div
            key={c.label}
            className="rounded-xl border border-slate-800 bg-slate-900/60 p-5"
          >
            <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
              {c.label}
            </div>
            <div className="mt-2 text-2xl font-bold text-slate-100">{c.value}</div>
            <div className="mt-1 text-xs text-slate-400">{c.sub}</div>
          </div>
        ))}
      </div>

      <div>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
            Repositories &amp; Alert Policies
          </h2>
          <Link
            href="/settings"
            className="text-xs text-cyan-400 hover:underline inline-flex items-center gap-1"
          >
            Configure Rules &amp; Alerts <ArrowRight className="h-3 w-3" />
          </Link>
        </div>
        {repos.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-8 text-center text-sm text-slate-500">
            No repositories scanned under this tenant yet. Run a scan in{" "}
            <Link href="/scans" className="text-cyan-400 underline">
              PR Scans &amp; AI
            </Link>
            !
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {repos.map((r) => (
              <div
                key={r.id}
                className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 flex items-center justify-between"
              >
                <div className="space-y-1.5">
                  <div className="font-mono text-sm font-semibold text-slate-100 flex items-center gap-2">
                    {r.latest_security_score !== null && r.latest_security_score >= 75 ? (
                      <ShieldCheck className="h-4 w-4 text-emerald-400" />
                    ) : (
                      <ShieldAlert className="h-4 w-4 text-amber-400" />
                    )}
                    {r.full_name}
                  </div>
                  <div className="flex flex-wrap gap-1.5 text-[11px]">
                    {r.enabled_scanners.map((sc) => (
                      <span
                        key={sc}
                        className="rounded bg-slate-800 px-2 py-0.5 text-slate-300"
                      >
                        {sc}
                      </span>
                    ))}
                    <span className="rounded bg-cyan-500/10 px-2 py-0.5 text-cyan-300">
                      Alert &lt; {r.min_score_alert}
                    </span>
                  </div>
                  <div className="text-xs text-slate-500">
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
                <div className="text-right">
                  <div className={`text-2xl font-bold ${scoreColor(r.latest_security_score)}`}>
                    {r.latest_security_score !== null ? `${r.latest_security_score}` : "-"}
                  </div>
                  <div className="text-[11px] text-slate-500">/ 100</div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/50 overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-4 font-semibold text-sm flex justify-between items-center">
          <span>Recent Pull Request Scans</span>
          <Link href="/scans" className="text-xs text-cyan-400 hover:underline">
            Open Scanner Workbench
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-900 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Repository / PR</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Findings</th>
                <th className="px-4 py-3">AI Review (AegisGate)</th>
                <th className="px-4 py-3">Duration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {scans.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    No PR scans recorded yet.
                  </td>
                </tr>
              ) : (
                scans.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3">
                      <div className="font-mono text-xs text-slate-200">
                        {s.repository} #{s.pr_number}
                      </div>
                      <div className="text-xs text-slate-500">{s.pr_title}</div>
                    </td>
                    <td className={`px-4 py-3 font-bold ${scoreColor(s.security_score)}`}>
                      {s.security_score}
                    </td>
                    <td className="px-4 py-3 text-xs">
                      <span className="text-rose-300 font-medium">{s.critical_count} CRIT</span> ·{" "}
                      <span className="text-amber-300">{s.high_count} HIGH</span> ·{" "}
                      <span className="text-slate-400">{s.medium_count + s.low_count} MED/LOW</span>
                    </td>
                    <td className="px-4 py-3 text-xs">
                      <span className="rounded bg-cyan-500/15 px-2 py-0.5 text-cyan-300 font-mono">
                        {s.ai_provider || s.ai_review_status}
                      </span>{" "}
                      <span className="text-slate-400 ml-1">${s.ai_cost_usd.toFixed(6)}</span>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-400">{s.duration_ms} ms</td>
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
