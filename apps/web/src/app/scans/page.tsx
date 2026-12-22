"use client";

import { useEffect, useState } from "react";
import { GitPullRequest, Play, Sparkles } from "lucide-react";
import { apiFetch, FindingItem, ScanItem } from "@/lib/api";

const SAMPLE_CODE = `import subprocess
def login(db, user):
    return db.execute(f"SELECT * FROM users WHERE name={user}")
`;

const SAMPLE_DOCKERFILE = `FROM python:latest
ADD . /app
`;

const SAMPLE_DIFF = `diff --git a/app/auth.py b/app/auth.py
--- a/app/auth.py
+++ b/app/auth.py
@@ -1,0 +1,3 @@
+import subprocess
+def login(db, user):
+    return db.execute(f"SELECT * FROM users WHERE name={user}")`;

export default function ScansPage() {
  const [scans, setScans] = useState<ScanItem[]>([]);
  const [selectedScan, setSelectedScan] = useState<ScanItem | null>(null);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [prCommentPayload, setPrCommentPayload] = useState<string>("");

  const [repoName, setRepoName] = useState("Ducbao1309/ai-docflow-sme");
  const [prTitle, setPrTitle] = useState("feat: add invoice query and Dockerfile");
  const [codeSnippet, setCodeSnippet] = useState(SAMPLE_CODE);
  const [dockerfileSnippet, setDockerfileSnippet] = useState(SAMPLE_DOCKERFILE);
  const [diffText, setDiffText] = useState(SAMPLE_DIFF);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadScans() {
    const list = await apiFetch<ScanItem[]>("/api/v1/scans?limit=20");
    setScans(list);
    if (list.length > 0 && !selectedScan) {
      await openScanDetail(list[0].id);
    }
  }

  async function openScanDetail(scanId: string) {
    setPrCommentPayload("");
    const detail = await apiFetch<{ scan: ScanItem; findings: FindingItem[] }>(
      `/api/v1/scans/${scanId}`
    );
    setSelectedScan(detail.scan);
    setFindings(detail.findings);
  }

  useEffect(() => {
    loadScans().catch((err) =>
      setError(err instanceof Error ? err.message : "Failed to load scans")
    );
  }, []);

  async function handleRunScan(e: React.FormEvent) {
    e.preventDefault();
    setRunning(true);
    setError(null);
    setPrCommentPayload("");
    try {
      const res = await apiFetch<{ scan: ScanItem; findings: FindingItem[] }>(
        "/api/v1/scans/manual",
        {
          method: "POST",
          body: JSON.stringify({
            repository: repoName,
            pr_number: Math.floor(Math.random() * 90) + 10,
            pr_title: prTitle,
            files: {
              "app/auth.py": codeSnippet,
              Dockerfile: dockerfileSnippet,
            },
            diff_text: diffText,
            run_ai_review: true,
            wait: true,
          }),
        }
      );
      setSelectedScan(res.scan);
      setFindings(res.findings);
      await loadScans();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setRunning(false);
    }
  }

  async function previewPRComments() {
    if (!selectedScan) return;
    setError(null);
    try {
      const res = await apiFetch<{
        scan: ScanItem;
        findings: FindingItem[];
        pr_review: { status: string; payload: unknown } | null;
      }>(`/api/v1/scans/${selectedScan.id}/review`, {
        method: "POST",
        body: JSON.stringify({ diff_text: diffText }),
      });
      setSelectedScan(res.scan);
      setFindings(res.findings);
      setPrCommentPayload(JSON.stringify(res.pr_review, null, 2));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to build PR review");
    }
  }

  return (
    <div className="space-y-8 max-w-6xl">
      <div>
        <div className="inline-flex items-center gap-1.5 rounded-full border border-indigo-400/25 bg-indigo-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-300 mb-2">
          <GitPullRequest className="h-3 w-3" /> Scanner Workbench
        </div>
        <h1 className="text-3xl font-bold tracking-tight text-white">PR Scans &amp; AI Code Review</h1>
        <p className="text-sm text-slate-400 mt-1">
          Run Semgrep + Trivy + Hadolint, slice git diff, and inspect AegisGate patch suggestions.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      <form onSubmit={handleRunScan} className="soc-card rounded-2xl p-6 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">Repository</label>
            <input
              value={repoName}
              onChange={(e) => setRepoName(e.target.value)}
              className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2.5 text-sm font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">PR Title</label>
            <input
              value={prTitle}
              onChange={(e) => setPrTitle(e.target.value)}
              className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2.5 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">app/auth.py</label>
            <textarea
              rows={4}
              value={codeSnippet}
              onChange={(e) => setCodeSnippet(e.target.value)}
              className="w-full rounded-xl border border-indigo-300/15 bg-black/50 p-3.5 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">Dockerfile</label>
            <textarea
              rows={4}
              value={dockerfileSnippet}
              onChange={(e) => setDockerfileSnippet(e.target.value)}
              className="w-full rounded-xl border border-indigo-300/15 bg-black/50 p-3.5 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={running}
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-indigo-500 to-cyan-500 px-5 py-2.5 text-sm font-semibold text-white shadow-lg shadow-indigo-500/20 hover:brightness-110 disabled:opacity-50 transition"
        >
          <Play className="h-4 w-4" />
          {running ? "Scanning & Calling AegisGate..." : "Run Static Scan + AI Review"}
        </button>
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="soc-card rounded-2xl p-4 space-y-2 max-h-[600px] overflow-y-auto">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 px-1 mb-2">
            Scan History ({scans.length})
          </div>
          {scans.map((s) => (
            <button
              key={s.id}
              onClick={() => openScanDetail(s.id)}
              className={`w-full text-left rounded-xl border p-3 transition ${
                selectedScan?.id === s.id
                  ? "border-cyan-400/45 bg-cyan-500/10"
                  : "border-white/[0.06] bg-black/30 hover:bg-white/[0.04]"
              }`}
            >
              <div className="flex justify-between items-center text-xs gap-2">
                <span className="font-mono text-slate-100 truncate">
                  {s.repository} #{s.pr_number}
                </span>
                <span className="font-bold tabular-nums text-amber-300">{s.security_score}</span>
              </div>
              <div className="mt-1 text-[11px] text-slate-400 truncate">{s.pr_title}</div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-2 space-y-4">
          {selectedScan ? (
            <>
              <div className="soc-card rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2 font-mono text-sm font-semibold text-white">
                    <GitPullRequest className="h-4 w-4 text-cyan-400" />
                    {selectedScan.repository} #{selectedScan.pr_number}
                  </div>
                  <div className="text-xs text-slate-400 mt-1">
                    Score: <strong className="text-white tabular-nums">{selectedScan.security_score}/100</strong>{" "}
                    · AI: <span className="text-cyan-300 font-mono">{selectedScan.ai_provider || selectedScan.ai_review_status}</span>{" "}
                    <span className="font-mono tabular-nums">(${selectedScan.ai_cost_usd.toFixed(6)})</span>
                  </div>
                </div>
                <button
                  onClick={previewPRComments}
                  className="inline-flex items-center gap-2 rounded-xl border border-cyan-400/35 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 transition"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  Generate GitHub PR Comment
                </button>
              </div>

              {prCommentPayload && (
                <pre className="rounded-2xl border border-indigo-300/15 bg-black/60 p-4 text-xs text-emerald-300 overflow-x-auto max-h-64 font-mono">
                  {prCommentPayload}
                </pre>
              )}

              <div className="space-y-3">
                {findings.map((f) => (
                  <div key={f.id} className="soc-card rounded-2xl p-5 space-y-3">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span
                        className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${
                          f.severity === "CRITICAL"
                            ? "border-rose-500/35 bg-rose-500/15 text-rose-300"
                            : f.severity === "HIGH"
                              ? "border-amber-500/35 bg-amber-500/15 text-amber-300"
                              : "border-sky-500/30 bg-sky-500/10 text-sky-300"
                        }`}
                      >
                        {f.severity}
                      </span>
                      <span className="rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-0.5 font-mono text-slate-300">
                        {f.tool}
                      </span>
                      <span className="font-mono text-cyan-300">
                        {f.file_path}:{f.line_start}
                      </span>
                      <span className="text-slate-500 font-mono text-[11px]">{f.rule_id}</span>
                    </div>
                    <div className="text-sm text-slate-200 leading-relaxed">
                      {f.ai_explanation || f.message}
                    </div>
                    {f.ai_patch_suggestion && (
                      <div className="rounded-xl border border-emerald-500/25 bg-black/50 p-3.5 font-mono text-xs text-emerald-300 whitespace-pre-wrap">
                        Fix: {f.ai_patch_suggestion}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="soc-card rounded-2xl p-10 text-center text-sm text-slate-500">
              Select a scan or run a new scan above.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
