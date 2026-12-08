"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Github, Shield, Sparkles } from "lucide-react";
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
    <div className="min-h-screen flex items-center justify-center p-6 bg-slate-950">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/70 p-8 space-y-6 shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-100">
              AegisDevSecOps Console
            </h1>
            <p className="text-xs text-slate-400">
              Multi-tenant PR Security &amp; AegisGate AI Reviewer
            </p>
          </div>
        </div>

        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
            {error}
          </div>
        )}

        <div className="space-y-3">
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
            className={`w-full flex items-center justify-center gap-2.5 rounded-lg border px-4 py-2.5 text-sm font-medium transition ${
              oauthEnabled
                ? "border-slate-600 bg-slate-800 hover:bg-slate-700 text-white"
                : "border-slate-800 bg-slate-900 text-slate-400 hover:bg-slate-800/70 cursor-pointer"
            }`}
          >
            <Github className="h-4 w-4" />
            Sign in with GitHub OAuth
            {!oauthEnabled && (
              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                Requires OAuth env
              </span>
            )}
          </a>
        </div>

        <div className="relative">
          <div className="absolute inset-0 flex items-center">
            <span className="w-full border-t border-slate-800" />
          </div>
          <div className="relative flex justify-center text-xs uppercase">
            <span className="bg-slate-900 px-2 text-slate-500">
              or instant local tenant session
            </span>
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
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm font-mono focus:outline-none focus:border-cyan-500"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !username.trim()}
            className="w-full flex items-center justify-center gap-2 rounded-lg bg-cyan-600 px-4 py-2.5 text-sm font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
          >
            <Sparkles className="h-4 w-4" />
            {loading ? "Signing in..." : "Enter Workspace (Demo Session)"}
          </button>
        </form>
      </div>
    </div>
  );
}
