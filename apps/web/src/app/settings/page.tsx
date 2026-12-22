"use client";

import { useEffect, useState } from "react";
import { BellRing, Save, Send } from "lucide-react";
import { AlertLogItem, apiFetch, RepoItem } from "@/lib/api";

const ALL_SCANNERS = ["semgrep", "trivy", "hadolint"];
const ALL_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

export default function SettingsPage() {
  const [repos, setRepos] = useState<RepoItem[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [scanners, setScanners] = useState<string[]>(ALL_SCANNERS);
  const [minScore, setMinScore] = useState<number>(75);
  const [severities, setSeverities] = useState<string[]>(["CRITICAL", "HIGH"]);
  const [slackUrl, setSlackUrl] = useState("");
  const [discordUrl, setDiscordUrl] = useState("");
  const [telegramToken, setTelegramToken] = useState("");
  const [telegramChatId, setTelegramChatId] = useState("");
  const [logs, setLogs] = useState<AlertLogItem[]>([]);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  function selectRepo(repo: RepoItem) {
    setSelectedId(repo.id);
    setScanners(repo.enabled_scanners);
    setMinScore(repo.min_score_alert);
    setSeverities(repo.alert_on_severities);
    setTelegramChatId(repo.telegram_chat_id || "");
    setSlackUrl("");
    setDiscordUrl("");
    setTelegramToken("");
  }

  async function loadAll() {
    const [repoList, logList] = await Promise.all([
      apiFetch<RepoItem[]>("/api/v1/repositories"),
      apiFetch<AlertLogItem[]>("/api/v1/alerts/logs"),
    ]);
    setRepos(repoList);
    setLogs(logList);
    if (repoList.length > 0) {
      const match = repoList.find((r) => r.id === selectedId) || repoList[0];
      selectRepo(match);
    }
  }

  useEffect(() => {
    loadAll().catch((err) =>
      setError(err instanceof Error ? err.message : "Failed to load settings")
    );
  }, []);

  function toggleItem(list: string[], value: string, setter: (v: string[]) => void) {
    if (list.includes(value)) {
      setter(list.filter((i) => i !== value));
    } else {
      setter([...list, value]);
    }
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedId) return;
    setError(null);
    setStatusMsg(null);
    try {
      const payload: Record<string, unknown> = {
        enabled_scanners: scanners,
        min_score_alert: minScore,
        alert_on_severities: severities,
      };
      if (slackUrl.trim()) payload.slack_webhook_url = slackUrl.trim();
      if (discordUrl.trim()) payload.discord_webhook_url = discordUrl.trim();
      if (telegramToken.trim()) payload.telegram_bot_token = telegramToken.trim();
      if (telegramChatId.trim()) payload.telegram_chat_id = telegramChatId.trim();

      await apiFetch(`/api/v1/repositories/${selectedId}/settings`, {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      setStatusMsg("Saved scanner rules & alert channels.");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save settings");
    }
  }

  async function handleTestAlert() {
    if (!selectedId) return;
    setError(null);
    setStatusMsg(null);
    try {
      const res = await apiFetch<{
        deliveries: Array<{ channel: string; status: string }>;
      }>(`/api/v1/repositories/${selectedId}/alerts/test`, { method: "POST" });
      const summary = res.deliveries.map((d) => `${d.channel}:${d.status}`).join(", ");
      setStatusMsg(`Test alert executed -> ${summary}`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Test alert failed");
    }
  }

  const activeRepo = repos.find((r) => r.id === selectedId);

  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <div className="inline-flex items-center gap-1.5 rounded-full border border-indigo-400/25 bg-indigo-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-300 mb-2">
          <BellRing className="h-3 w-3" /> Policy &amp; Routing
        </div>
        <h1 className="text-3xl font-bold tracking-tight text-white">Scanner Rules &amp; Alert Channels</h1>
        <p className="text-sm text-slate-400 mt-1">
          Configure static analyzers per repository and dispatch Slack, Discord, or Telegram alerts.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200">
          {error}
        </div>
      )}
      {statusMsg && (
        <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3.5 text-xs text-emerald-200">
          {statusMsg}
        </div>
      )}

      {repos.length === 0 ? (
        <div className="soc-card rounded-2xl p-8 text-sm text-slate-400">
          Run at least one PR scan first to register a repository for rule &amp; alert configuration.
        </div>
      ) : (
        <form onSubmit={handleSave} className="soc-card rounded-2xl p-6 space-y-5">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">Target Repository</label>
            <select
              value={selectedId}
              onChange={(e) => {
                const found = repos.find((r) => r.id === e.target.value);
                if (found) selectRepo(found);
              }}
              className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2.5 text-sm font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
            >
              {repos.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.full_name}
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-2">Enabled Scanners</label>
              <div className="space-y-2 text-sm">
                {ALL_SCANNERS.map((s) => (
                  <label key={s} className="flex items-center gap-2 text-slate-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={scanners.includes(s)}
                      onChange={() => toggleItem(scanners, s, setScanners)}
                    />
                    <span className="font-mono text-xs">{s}</span>
                  </label>
                ))}
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-2">Alert on Severities</label>
              <div className="space-y-2 text-sm">
                {ALL_SEVERITIES.map((sev) => (
                  <label key={sev} className="flex items-center gap-2 text-slate-200 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={severities.includes(sev)}
                      onChange={() => toggleItem(severities, sev, setSeverities)}
                    />
                    <span className="font-mono text-xs">{sev}</span>
                  </label>
                ))}
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-2">
                Alert if Score Below ({minScore}/100)
              </label>
              <input
                type="number"
                min={0}
                max={100}
                value={minScore}
                onChange={(e) => setMinScore(Number(e.target.value))}
                className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2 text-sm text-slate-100 tabular-nums focus:border-cyan-400 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-4 border-t border-white/[0.06]">
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">
                Slack Webhook URL{" "}
                {activeRepo?.slack_configured && (
                  <span className="text-emerald-400">
                    (Configured: {activeRepo.slack_webhook_preview})
                  </span>
                )}
              </label>
              <input
                value={slackUrl}
                onChange={(e) => setSlackUrl(e.target.value)}
                placeholder="https://hooks.slack.com/services/..."
                className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">
                Discord Webhook URL{" "}
                {activeRepo?.discord_configured && (
                  <span className="text-emerald-400">
                    (Configured: {activeRepo.discord_webhook_preview})
                  </span>
                )}
              </label>
              <input
                value={discordUrl}
                onChange={(e) => setDiscordUrl(e.target.value)}
                placeholder="https://discord.com/api/webhooks/..."
                className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">
                Telegram Bot Token{" "}
                {activeRepo?.telegram_configured && (
                  <span className="text-emerald-400">(Configured)</span>
                )}
              </label>
              <input
                value={telegramToken}
                onChange={(e) => setTelegramToken(e.target.value)}
                placeholder="123456789:ABC..."
                className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1.5">Telegram Chat ID</label>
              <input
                value={telegramChatId}
                onChange={(e) => setTelegramChatId(e.target.value)}
                placeholder="-1001234567890"
                className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex flex-wrap gap-3">
            <button
              type="submit"
              className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-indigo-500 to-cyan-500 px-5 py-2.5 text-sm font-semibold text-white shadow-lg shadow-indigo-500/20 hover:brightness-110 transition"
            >
              <Save className="h-4 w-4" />
              Save Policy &amp; Webhooks
            </button>
            <button
              type="button"
              onClick={handleTestAlert}
              className="inline-flex items-center gap-2 rounded-xl border border-white/15 bg-white/[0.05] px-4 py-2.5 text-sm font-medium text-slate-200 hover:bg-white/[0.1] transition"
            >
              <Send className="h-4 w-4" />
              Send Test Alert
            </button>
          </div>
        </form>
      )}

      <div className="soc-card rounded-2xl p-6 space-y-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <BellRing className="h-4 w-4 text-cyan-400" />
          Alert Delivery History
        </div>
        {logs.length === 0 ? (
          <div className="text-xs text-slate-500">No alerts dispatched yet.</div>
        ) : (
          <div className="space-y-2">
            {logs.map((l) => (
              <div
                key={l.id}
                className="rounded-xl border border-white/[0.06] bg-black/30 p-3.5 text-xs space-y-1"
              >
                <div className="flex justify-between">
                  <span className="font-mono text-slate-200">
                    {l.repository} · {l.channel}
                  </span>
                  <span
                    className={`font-semibold ${
                      l.status === "sent"
                        ? "text-emerald-400"
                        : l.status === "dry_run"
                          ? "text-amber-300"
                          : "text-rose-400"
                    }`}
                  >
                    {l.status}
                  </span>
                </div>
                <div className="text-slate-400 whitespace-pre-wrap">{l.message}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
