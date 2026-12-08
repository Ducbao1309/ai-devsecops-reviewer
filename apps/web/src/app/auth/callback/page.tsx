"use client";

import { Suspense, useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { API_URL, saveSession, TenantUser } from "@/lib/api";

function CallbackHandler() {
  const router = useRouter();
  const params = useSearchParams();
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const token = params.get("token");
    if (!token) {
      setError("Missing authentication token from GitHub callback.");
      return;
    }

    fetch(`${API_URL}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then(async (res) => {
        if (!res.ok) throw new Error(await res.text());
        return res.json() as Promise<TenantUser>;
      })
      .then((user) => {
        saveSession(token, user);
        router.replace("/");
      })
      .catch((err) => {
        setError(err instanceof Error ? err.message : "OAuth verification failed");
      });
  }, [params, router]);

  return (
    <div className="min-h-screen flex items-center justify-center p-6 text-sm">
      {error ? (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-6 text-rose-200">
          {error}
        </div>
      ) : (
        <div className="text-slate-400">Completing GitHub OAuth login...</div>
      )}
    </div>
  );
}

export default function AuthCallbackPage() {
  return (
    <Suspense fallback={<div className="p-8 text-sm text-slate-400">Loading...</div>}>
      <CallbackHandler />
    </Suspense>
  );
}
