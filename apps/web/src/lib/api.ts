export const API_URL =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8002";

const TOKEN_STORAGE_KEY = "devsecops_session_token";
const USER_STORAGE_KEY = "devsecops_user";

export interface TenantUser {
  id: string;
  username: string;
  display_name: string;
  avatar_url: string;
  auth_mode: string;
  plan?: string;
}

export interface QuotaStatus {
  username: string;
  plan: string;
  repos_used: number;
  max_repos: number;
  monthly_prs_used: number;
  max_monthly_prs: number;
  repo_limit_reached: boolean;
  pr_limit_reached: boolean;
  quota_exceeded: boolean;
  warning_banner: boolean;
  upgrade_cta: string;
}

export interface RepoItem {
  id: string;
  full_name: string;
  owner_username: string;
  default_branch: string;
  enabled_scanners: string[];
  is_active: boolean;
  min_score_alert: number;
  alert_on_severities: string[];
  slack_configured: boolean;
  discord_configured: boolean;
  telegram_configured: boolean;
  slack_webhook_preview: string;
  discord_webhook_preview: string;
  telegram_chat_id: string;
  latest_security_score: number | null;
  latest_scan_status: string | null;
  scans_count: number;
  created_at: string;
}

export interface ScanItem {
  id: string;
  repository: string;
  pr_number: number;
  pr_title: string;
  head_sha: string;
  source: string;
  status: string;
  security_score: number;
  findings_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  scanner_modes: Record<string, string>;
  ai_review_status: string;
  ai_provider: string | null;
  ai_cost_usd: number;
  pr_comment_status: string;
  duration_ms: number;
  created_at: string;
}

export interface FindingItem {
  id: string;
  tool: string;
  rule_id: string;
  severity: string;
  file_path: string;
  line_start: number;
  line_end: number;
  message: string;
  cwe: string | null;
  code_snippet: string | null;
  confidence?: number;
  ai_explanation: string | null;
  ai_patch_suggestion: string | null;
}

export interface CILogAnalysisItem {
  id: string;
  repository: string;
  workflow_name: string;
  branch: string;
  commit_sha: string;
  error_summary: string;
  root_cause: string;
  suspected_commit_sha: string | null;
  suggested_fix: string;
  confidence: number;
  ai_mode: string;
  ai_provider: string | null;
  ai_cost_usd: number;
  raw_log_excerpt: string;
  created_at: string;
}

export interface AlertLogItem {
  id: string;
  repository: string;
  scan_id: string | null;
  channel: string;
  status: string;
  message: string;
  error_message: string | null;
  created_at: string;
}

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function getStoredUser(): TenantUser | null {
  if (typeof window === "undefined") return null;
  const raw = localStorage.getItem(USER_STORAGE_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as TenantUser;
  } catch {
    return null;
  }
}

export function saveSession(token: string, user: TenantUser): void {
  localStorage.setItem(TOKEN_STORAGE_KEY, token);
  localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
}

export function clearSession(): void {
  localStorage.removeItem(TOKEN_STORAGE_KEY);
  localStorage.removeItem(USER_STORAGE_KEY);
}

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`HTTP ${res.status}: ${text}`);
  }
  return res.json() as Promise<T>;
}
