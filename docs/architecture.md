# Bản vẽ Kỹ thuật Chi tiết — Chặng 2: AI DevSecOps & PR Reviewer SaaS

> **Vị trí trong CV Ecosystem:** Đây là **Dự án 02 / 03 (Chặng 2 — Tuần 3–6 Hoàn Thiện)** — SaaS multi-tenant tự động nhận Pull Request & workflow từ GitHub (Idempotency + Free Plan Quota Guard), chạy quét tĩnh (**Semgrep**, **Trivy**, **Hadolint**) kèm Path Filtering + Deduplication qua hàng đợi **Redis + ARQ**, cắt `git diff` gửi qua **Chặng 1 (AegisGate)** để giải thích lỗ hổng + gợi ý patch + comment inline theo ngưỡng `confidence >= 0.75`, phân tích CI Build Log lỗi, gửi cảnh báo **Slack / Discord / Telegram**, và gom log truy vết theo `pr_id` / `delivery_id` bằng **Grafana Loki**.

---

## 1. Kiến trúc & Luồng Request của Chặng 2 (`Tuần 3–6`)

```mermaid
flowchart TD
    UI["Next.js Multi-tenant UI (:3002)"] -->|"GitHub OAuth / Demo JWT + REST API"| API["FastAPI Backend (:8002)"]
    GH["GitHub Pull Request / CI workflow_run"] -->|"POST /webhooks/github (HMAC-SHA256)"| API

    subgraph PIPELINE["Luồng xử lý PR Scan, AI Review & Alerts"]
        direction TB
        W1["1. HMAC Auth + Idempotency (delivery_id/SHA) + Quota Guard"] --> W2["2. Enqueue Redis + ARQ (:6380) / asyncio Dev"]
        W2 --> W3["3. Scanners: Semgrep + Trivy + Hadolint"]
        W3 --> W3B["4. Path Filtering (tests/locks/docs) & Cross-tool Dedup"]
        W3B --> W4["5. Cat git diff quanh dong loi (diff_slicer)"]
        W4 -->|"POST /v1/chat/completions"| AG["Chặng 1: AegisGate (:8000/v1)"]
        AG -->|"Explanation + Patch + Confidence"| W5["6. Inline Comment (>=0.75 CRIT/HIGH) + Summary Table + Alerts"]
    end

    subgraph OBSERVABILITY["Centralized Logging & Metrics"]
        direction TB
        LOG["JSON Logs (pr_id / delivery_id) -> Promtail -> Grafana Loki (:3100)"]
        MET["/metrics -> Prometheus (:9091)"]
        LOG --> GF["Grafana (:3003)"]
        MET --> GF
    end

    API --> W1
    W5 --> DB[("PostgreSQL (:5434) / SQLite Dev")]
    API --> LOG
    API --> MET
```

### Luồng xử lý chính (Tuần 3–5)

1. **Multi-tenant Auth ([auth.py](../apps/api/app/api/v1/auth.py), [core/auth.py](../apps/api/app/core/auth.py)):**
   - Hỗ trợ đăng nhập **GitHub OAuth** (`/api/v1/auth/github/login` → `/callback`) hoặc **Demo Session** (`/api/v1/auth/demo`), phát hành token ký HMAC-SHA256 và cô lập dữ liệu repo/scan/alert theo từng `owner_username`.
2. **Webhook, ARQ Worker & Static Scanners ([github.py](../apps/api/app/api/webhooks/github.py), [runner.py](../apps/api/app/services/scanners/runner.py)):**
   - Nhận sự kiện `pull_request` / `workflow_run` (kiểm tra `X-Hub-Signature-256`), chạy song song **Semgrep**, **Trivy**, **Hadolint** trong worker ARQ và tính `security_score` (`0–100`).
3. **AI PR Review & CI Log Analyzer qua AegisGate Chặng 1 ([pr_reviewer.py](../apps/api/app/services/ai/pr_reviewer.py), [ci_log_analyzer.py](../apps/api/app/services/ai/ci_log_analyzer.py)):**
   - Cắt hunk `git diff` quanh dòng lỗi (`diff_slicer.py`) hoặc trích dòng lỗi CI log (`trim_ci_error_log`) + 5 commit gần nhất gửi qua Chặng 1 (`AegisGate`), trả giải thích + patch + dựng payload GitHub PR inline comments (`pr_commenter.py`).
4. **Rule Engine & Multi-channel Alerting ([repositories.py](../apps/api/app/api/v1/repositories.py), [notifier.py](../apps/api/app/services/alerts/notifier.py)):**
   - Mỗi repo cấu hình riêng bộ scanner, `min_score_alert`, `alert_on_severities` và webhook **Slack / Discord / Telegram**; tự động bắn cảnh báo khi scan vi phạm ngưỡng và lưu nhật ký vào `alert_delivery_logs`.
5. **Observability & CI/CD ([loki-config.yml](../infra/loki/loki-config.yml), [promtail-config.yml](../infra/promtail/promtail-config.yml), [ci.yml](../.github/workflows/ci.yml), [deploy.yml](../.github/workflows/deploy.yml)):**
   - Log JSON từ API/Worker được Promtail đẩy vào **Grafana Loki** (`:3100`), kết hợp metrics Prometheus (`:9091`) trên Grafana (`:3003`); CI kiểm tra `ruff` + `pytest` + `next build`, kèm CD SSH deploy lên VPS.

---

## 2. Database Schema (Chặng 2 — Tuần 3–5)

```mermaid
erDiagram
    TENANT_USERS ||--o{ REPOSITORIES : owns
    REPOSITORIES ||--o{ PULL_REQUEST_SCANS : tracks
    REPOSITORIES ||--o{ CI_LOG_ANALYSES : monitors
    REPOSITORIES ||--o{ ALERT_DELIVERY_LOGS : notifies
    PULL_REQUEST_SCANS ||--o{ SECURITY_FINDINGS : detects

    TENANT_USERS {
        string id PK
        string github_id UK
        string username UK
        string display_name
        string auth_mode
        datetime created_at
    }
    REPOSITORIES {
        string id PK
        string full_name UK
        string owner_username
        json enabled_scanners
        float min_score_alert
        json alert_on_severities
        string slack_webhook_url
        string discord_webhook_url
        string telegram_chat_id
        datetime created_at
    }
    PULL_REQUEST_SCANS {
        string id PK
        string repository_id FK
        int pr_number
        string status
        float security_score
        int findings_count
        string ai_review_status
        string ai_provider
        float ai_cost_usd
        string pr_comment_status
        datetime created_at
    }
    SECURITY_FINDINGS {
        string id PK
        string scan_id FK
        string tool
        string rule_id
        string severity
        string file_path
        int line_start
        text ai_explanation
        text ai_patch_suggestion
    }
    CI_LOG_ANALYSES {
        string id PK
        string repository_id FK
        string commit_sha
        text error_summary
        text root_cause
        string suspected_commit_sha
        text suggested_fix
        float confidence
    }
    ALERT_DELIVERY_LOGS {
        string id PK
        string repository_id FK
        string scan_id
        string channel
        string status
        text message
        datetime created_at
    }
```

---

## 3. Đánh giá Chất lượng (Tuần 6 Completed)

- **Golden Dataset & A/B Benchmark ([eval_dataset.json](../apps/api/benchmarks/eval_dataset.json), [run_eval.py](../apps/api/benchmarks/run_eval.py)):** 15 PR mẫu gồm 8 PR chứa lỗ hổng thật, 4 PR bẫy an toàn, và 3 CI Build Log lỗi.
- **Tuned Hybrid Result:** Nâng Recall từ **66.7% → 100.0%**, Precision từ **72.7% → 100.0%**, giảm Clean PR FPR từ **25.0% → 0.0%**, và đạt **100.0%** chẩn đoán đúng root-cause/commit CI.
- **Độ tin cậy SaaS:** Webhook Idempotency (`delivery_id` + commit SHA), Free Plan Quota Guard (`2 repos / 20 PRs/tháng`), và structured JSON tracing trên Grafana Loki theo `pr_id` / `delivery_id`.
