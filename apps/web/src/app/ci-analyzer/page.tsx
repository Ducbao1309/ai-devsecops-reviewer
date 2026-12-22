"use client";

import { useEffect, useState } from "react";
import { TerminalSquare } from "lucide-react";
import { apiFetch, CILogAnalysisItem } from "@/lib/api";

const SAMPLE_LOG = `Step 1: Checkout OK
Step 2: Install deps OK
FAILED tests/test_invoice.py - ImportError: cannot import name 'parse_pdf' from 'app.ocr'
Error: Process completed with exit code 1.`;

export default function CIAnalyzerPage() {
  const [repository, setRepository] = useState("Ducbao1309/ai-docflow-sme");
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
        <div className="inline-flex items-center gap-1.5 rounded-full border border-indigo-400/25 bg-indigo-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-indigo-300 mb-2">
          <TerminalSquare className="h-3 w-3" /> Failure Diagnostics
        </div>
        <h1 className="text-3xl font-bold tracking-tight text-white">CI Build Log Analyzer</h1>
        <p className="text-sm text-slate-400 mt-1">
          Trim noisy CI build logs, correlate recent commits, and pinpoint root causes via AegisGate.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      <form onSubmit={handleAnalyze} className="soc-card rounded-2xl p-6 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">Repository</label>
            <input
              value={repository}
              onChange={(e) => setRepository(e.target.value)}
              className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2.5 text-sm font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">Recent Commit SHA</label>
            <input
              value={commitSha}
              onChange={(e) => setCommitSha(e.target.value)}
              className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2.5 text-sm font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">Recent Commit Message</label>
            <input
              value={commitMsg}
              onChange={(e) => setCommitMsg(e.target.value)}
              className="w-full rounded-xl border border-indigo-300/15 bg-black/40 px-3.5 py-2.5 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-400 mb-1.5">Failed CI Log Output</label>
          <textarea
            rows={5}
            value={rawLog}
            onChange={(e) => setRawLog(e.target.value)}
            className="w-full rounded-xl border border-indigo-300/15 bg-black/50 p-4 text-xs font-mono text-slate-100 focus:border-cyan-400 focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={loading || rawLog.trim().length < 10}
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-indigo-500 to-cyan-500 px-5 py-2.5 text-sm font-semibold text-white shadow-lg shadow-indigo-500/20 hover:brightness-110 disabled:opacity-50 transition"
        >
          <TerminalSquare className="h-4 w-4" />
          {loading ? "Analyzing with AegisGate..." : "Analyze CI Failure"}
        </button>
      </form>

      {result && (
        <div className="soc-card rounded-2xl p-6 space-y-3 border-cyan-400/25">
          <div className="flex flex-wrap gap-2 text-xs font-mono">
            <span className="rounded-full border border-cyan-400/30 bg-cyan-500/15 px-3 py-1 text-cyan-300 font-semibold">
              Provider: {result.ai_provider || result.ai_mode}
            </span>
            <span className="rounded-full border border-amber-500/30 bg-amber-500/15 px-3 py-1 text-amber-300">
              Suspected: {result.suspected_commit_sha || "N/A"}
            </span>
            <span className="rounded-full border border-emerald-500/30 bg-emerald-500/15 px-3 py-1 text-emerald-300 tabular-nums">
              Confidence: {Math.round(result.confidence * 100)}%
            </span>
          </div>
          <div className="text-sm font-semibold text-white">{result.error_summary}</div>
          <div className="text-xs text-slate-300 leading-relaxed">
            <strong className="text-slate-100">Root Cause:</strong> {result.root_cause}
          </div>
          <div className="rounded-xl border border-emerald-500/25 bg-black/50 p-3.5 text-xs text-emerald-300 font-mono">
            Suggested Fix: {result.suggested_fix}
          </div>
        </div>
      )}

      {history.length > 0 && (
        <div className="soc-card rounded-2xl p-6 space-y-3">
          <h2 className="text-sm font-semibold text-white">Recent CI Analyses</h2>
          <div className="space-y-2">
            {history.map((h) => (
              <div
                key={h.id}
                className="rounded-xl border border-white/[0.06] bg-black/30 p-3.5 text-xs space-y-1"
              >
                <div className="flex justify-between text-slate-400 font-mono">
                  <span>
                    {h.repository} ({h.commit_sha})
                  </span>
                  <span className="text-cyan-300">{h.ai_provider || h.ai_mode}</span>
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
