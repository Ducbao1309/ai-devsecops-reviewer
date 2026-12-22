"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Github, Shield, ShieldCheck, Sparkles, TerminalSquare } from "lucide-react";
import { API_URL, apiFetch, saveSession, TenantUser } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("Ducbao1309");
  const [oauthEnabled, setOauthEnabled] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<{ oauth_configured: boolean }>("/api/v1/auth/github/status")
      .then((res) => setOauthEnabled(res.oauth_configured))
      .catch(() => setOauthEnabled(false));
  }, []);

  async function handleDemoLogin(e: React.FormEvent) {
    e.preventDefault();
    if (!username.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ access_token: string; user: TenantUser }>(
        "/api/v1/auth/demo",
        {
          method: "POST",
          body: JSON.stringify({ username: username.trim() }),
        }
      );
      saveSession(res.access_token, res.user);
      router.replace("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to sign in");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-6 soc-bg">
      <div className="w-full max-w-md soc-card rounded-3xl p-8 space-y-6">
        <div className="flex items-center gap-3.5">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-indigo-500 to-cyan-500 text-white shadow-lg shadow-indigo-500/30">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight text-white">
              Aegis<span className="text-cyan-400">DevSecOps</span>
            </h1>
            <p className="text-xs text-slate-400">
              Multi-tenant PR Security &amp; AI Code Review
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-2 text-[11px] text-slate-300">
          <div className="rounded-xl border border-white/[0.07] bg-black/30 px-3 py-2 flex items-center gap-2">
            <ShieldCheck className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
            Semgrep · Trivy · Hadolint
          </div>
          <div className="rounded-xl border border-white/[0.07] bg-black/30 px-3 py-2 flex items-center gap-2">
            <TerminalSquare className="h-3.5 w-3.5 text-indigo-400 shrink-0" />
            CI Root-Cause AI
          </div>
        </div>

        {error && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
            {error}
          </div>
        )}

        <a
          href={oauthEnabled ? `${API_URL}/api/v1/auth/github/login` : undefined}
          onClick={(e) => {
            if (!oauthEnabled) {
              e.preventDefault();
              setError(
                "GitHub OAuth App (GITHUB_CLIENT_ID/SECRET) is not configured in .env yet — use Demo Workspace Login below."
              );
            }
          }}
          className={`w-full flex items-center justify-center gap-2.5 rounded-xl border px-4 py-2.5 text-sm font-semibold transition ${
            oauthEnabled
              ? "border-white/20 bg-white/10 hover:bg-white/15 text-white"
              : "border-white/10 bg-black/30 text-slate-400 hover:bg-white/[0.04] cursor-pointer"
          }`}
        >
          <Github className="h-4 w-4" />
          Sign in with GitHub OAuth
          {!oauthEnabled && (
            <span className="rounded-full bg-white/[0.08] px-2 py-0.5 text-[10px] text-slate-400">
              Requires OAuth env
            </span>
          )}
        </a>

        <div className="relative">
          <div className="absolute inset-0 flex items-center">
            <span className="w-full border-t border-white/[0.08]" />
          </div>
          <div className="relative flex justify-center text-[10px] uppercase tracking-wider">
            <span className="bg-[#0e1422] px-3 text-slate-500">or instant tenant session</span>
          </div>
        </div>

        <form onSubmit={handleDemoLogin} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">
              Tenant Username (isolates repos &amp; alerts)
            </label>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Ducbao1309"
              className="w-full rounded-xl border border-indigo-300/15 bg-black/45 px-3.5 py-2.5 text-sm font-mono text-white focus:outline-none focus:border-cyan-400"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !username.trim()}
            className="w-full flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-indigo-500 to-cyan-500 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-indigo-500/25 hover:brightness-110 disabled:opacity-50 transition"
          >
            <Sparkles className="h-4 w-4" />
            {loading ? "Signing in..." : "Enter Workspace (Demo Session)"}
          </button>
        </form>
      </div>
    </div>
  );
}
