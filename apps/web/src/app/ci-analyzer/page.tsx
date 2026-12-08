"use client";

import { useEffect, useState } from "react";
import { TerminalSquare } from "lucide-react";
import { apiFetch, CILogAnalysisItem } from "@/lib/api";

const SAMPLE_LOG = `Step 1: Checkout OK
Step 2: Install deps OK
FAILED tests/test_invoice.py - ImportError: cannot import name 'parse_pdf' from 'app.ocr'
Error: Process completed with exit code 1.`;

export default function CIAnalyzerPage() {
  const [repository, setRepository] = useState("Ducbao1309/03-ai-docflow-sme");
  const [commitSha, setCommitSha] = useState("a1b2c3d");
  const [commitMsg, setCommitMsg] = useState(
    "refactor: rename parse_pdf to extract_pdf_pages in app/ocr.py"
  );
  const [rawLog, setRawLog] = useState(SAMPLE_LOG);
  const [result, setResult] = useState<CILogAnalysisItem | null>(null);
  const [history, setHistory] = useState<CILogAnalysisItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadHistory() {
    const rows = await apiFetch<CILogAnalysisItem[]>("/api/v1/ci-logs?limit=10");
    setHistory(rows);
  }

  useEffect(() => {
    loadHistory().catch(() => {});
  }, []);

  async function handleAnalyze(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<CILogAnalysisItem>("/api/v1/ci-logs/analyze", {
        method: "POST",
        body: JSON.stringify({
          repository,
          branch: "main",
          commit_sha: commitSha,
          raw_log: rawLog,
          recent_commits: [
            { sha: commitSha, message: commitMsg, author: "Ducbao1309" },
          ],
        }),
      });
      setResult(res);
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze CI log");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">CI Build Log Analyzer</h1>
        <p className="text-sm text-slate-400 mt-1">
          Trim noisy CI build logs, correlate recent commits, and pinpoint root causes via AegisGate.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
          {error}
        </div>
      )}

      <form
        onSubmit={handleAnalyze}
        className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4"
      >
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Repository</label>
            <input
              value={repository}
              onChange={(e) => setRepository(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Recent Commit SHA</label>
            <input
              value={commitSha}
              onChange={(e) => setCommitSha(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Recent Commit Message</label>
            <input
              value={commitMsg}
              onChange={(e) => setCommitMsg(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1">Failed CI Log Output</label>
          <textarea
            rows={5}
            value={rawLog}
            onChange={(e) => setRawLog(e.target.value)}
            className="w-full rounded-xl border border-slate-700 bg-slate-950 p-4 text-xs font-mono"
          />
        </div>

        <button
          type="submit"
          disabled={loading || rawLog.trim().length < 10}
          className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
        >
          <TerminalSquare className="h-4 w-4" />
          {loading ? "Analyzing with AegisGate..." : "Analyze CI Failure"}
        </button>
      </form>

      {result && (
        <div className="rounded-xl border border-cyan-500/30 bg-slate-900/70 p-5 space-y-3">
          <div className="flex flex-wrap gap-2 text-xs">
            <span className="rounded bg-cyan-500/15 px-2.5 py-1 text-cyan-300 font-medium">
              Provider: {result.ai_provider || result.ai_mode}
            </span>
            <span className="rounded bg-amber-500/15 px-2.5 py-1 text-amber-300 font-mono">
              Suspected Commit: {result.suspected_commit_sha || "N/A"}
            </span>
            <span className="rounded bg-emerald-500/15 px-2.5 py-1 text-emerald-300">
              Confidence: {Math.round(result.confidence * 100)}%
            </span>
          </div>
          <div className="text-sm font-semibold text-slate-100">{result.error_summary}</div>
          <div className="text-xs text-slate-300">
            <strong>Root Cause:</strong> {result.root_cause}
          </div>
          <div className="rounded-lg border border-emerald-500/30 bg-slate-950 p-3 text-xs text-emerald-300 font-mono">
            Suggested Fix: {result.suggested_fix}
          </div>
        </div>
      )}

      {history.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-5 space-y-3">
          <h2 className="text-sm font-semibold">Recent CI Analyses</h2>
          <div className="space-y-2">
            {history.map((h) => (
              <div
                key={h.id}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs space-y-1"
              >
                <div className="flex justify-between text-slate-400 font-mono">
                  <span>
                    {h.repository} ({h.commit_sha})
                  </span>
                  <span>{h.ai_provider || h.ai_mode}</span>
                </div>
                <div className="text-slate-200">{h.error_summary}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
