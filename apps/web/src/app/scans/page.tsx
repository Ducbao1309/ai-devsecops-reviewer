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

  const [repoName, setRepoName] = useState("Ducbao1309/03-ai-docflow-sme");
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
        <h1 className="text-2xl font-bold tracking-tight">PR Scans &amp; AI Code Review</h1>
        <p className="text-sm text-slate-400 mt-1">
          Run Semgrep + Trivy + Hadolint, slice git diff, and inspect AegisGate patch suggestions.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      <form
        onSubmit={handleRunScan}
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Repository</label>
            <input
              value={repoName}
              onChange={(e) => setRepoName(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">PR Title</label>
            <input
              value={prTitle}
              onChange={(e) => setPrTitle(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">app/auth.py</label>
            <textarea
              rows={4}
              value={codeSnippet}
              onChange={(e) => setCodeSnippet(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs font-mono"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Dockerfile</label>
            <textarea
              rows={4}
              value={dockerfileSnippet}
              onChange={(e) => setDockerfileSnippet(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-xs font-mono"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={running}
          className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
        >
          <Play className="h-4 w-4" />
          {running ? "Scanning & Calling AegisGate..." : "Run Static Scan + AI Review"}
        </button>
      </form>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2 max-h-[600px] overflow-y-auto">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
            Scan History ({scans.length})
          </div>
          {scans.map((s) => (
            <button
              key={s.id}
              onClick={() => openScanDetail(s.id)}
              className={`w-full text-left rounded-lg border p-3 transition ${
                selectedScan?.id === s.id
                  ? "border-cyan-500/50 bg-cyan-500/10"
                  : "border-slate-800 bg-slate-950/60 hover:bg-slate-800/40"
              }`}
            >
              <div className="flex justify-between items-center text-xs">
                <span className="font-mono text-slate-200 truncate">
                  {s.repository} #{s.pr_number}
                </span>
                <span className="font-bold text-amber-300">{s.security_score}</span>
              </div>
              <div className="mt-1 text-[11px] text-slate-400 truncate">{s.pr_title}</div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-2 space-y-4">
          {selectedScan ? (
            <>
              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 flex flex-wrap items-center justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2 font-mono text-sm font-semibold">
                    <GitPullRequest className="h-4 w-4 text-cyan-400" />
                    {selectedScan.repository} #{selectedScan.pr_number}
                  </div>
                  <div className="text-xs text-slate-400 mt-1">
                    Score: <strong className="text-slate-200">{selectedScan.security_score}/100</strong>{" "}
                    · AI: <span className="text-cyan-300">{selectedScan.ai_provider || selectedScan.ai_review_status}</span>{" "}
                    (${selectedScan.ai_cost_usd.toFixed(6)})
                  </div>
                </div>
                <button
                  onClick={previewPRComments}
                  className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  Generate GitHub PR Comment
                </button>
              </div>

              {prCommentPayload && (
                <pre className="rounded-xl border border-slate-800 bg-slate-950 p-4 text-xs text-emerald-300 overflow-x-auto max-h-64">
                  {prCommentPayload}
                </pre>
              )}

              <div className="space-y-3">
                {findings.map((f) => (
                  <div
                    key={f.id}
                    className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span
                        className={`rounded px-2 py-0.5 font-semibold ${
                          f.severity === "CRITICAL"
                            ? "bg-rose-500/20 text-rose-300"
                            : f.severity === "HIGH"
                            ? "bg-amber-500/20 text-amber-300"
                            : "bg-slate-800 text-slate-300"
                        }`}
                      >
                        {f.severity}
                      </span>
                      <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-slate-300">
                        {f.tool}
                      </span>
                      <span className="font-mono text-cyan-300">
                        {f.file_path}:{f.line_start}
                      </span>
                      <span className="text-slate-500">{f.rule_id}</span>
                    </div>
                    <div className="text-sm text-slate-200">{f.ai_explanation || f.message}</div>
                    {f.ai_patch_suggestion && (
                      <div className="rounded-lg border border-emerald-500/30 bg-slate-950 p-3 font-mono text-xs text-emerald-300 whitespace-pre-wrap">
                        Fix: {f.ai_patch_suggestion}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-10 text-center text-sm text-slate-500">
              Select a scan or run a new scan above.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
