# AI DevSecOps & PR Reviewer SaaS (Project 02 / 03)

> **CV Ecosystem — Chặng 2/3 (Tuần 3–6 Hoàn Thiện):** SaaS multi-tenant tự động quét bảo mật Pull Request (**Semgrep**, **Trivy**, **Hadolint**) qua **Redis + ARQ**, giảm nhiễu bằng **Path Filtering + Cross-tool Deduplication + Confidence Thresholding (`>= 0.75`)**, cắt `git diff` gửi sang **AegisGate (Chặng 1)** để AI giải thích + đề xuất patch + comment đúng dòng PR, phân tích CI Build Log lỗi, cấu hình rule & cảnh báo **Slack / Discord / Telegram**, bảo vệ bởi **Webhook Idempotency + Free Plan Quota Guard**, và truy vết log theo `pr_id` / `delivery_id` trên **Grafana Loki + Prometheus**.

Tài liệu kiến trúc chi tiết xem tại [docs/architecture.md](docs/architecture.md).

```mermaid
flowchart LR
    GH["GitHub Webhook / PR"] --> API["FastAPI Control Plane (:8002)<br/>HMAC + Idempotency + Quota"]
    API --> Q["Redis + ARQ Worker"]
    Q --> S["Semgrep + Trivy + Hadolint<br/>Noise Filter + Cross-tool Dedup"]
    S --> AG["AegisGate (Chặng 1 :8000)<br/>PII Guardrails + Cache"]
    AG --> PR["GitHub Inline PR Review<br/>+ Slack/Discord/Telegram"]
    API --> OBS["Prometheus (:9091) + Loki (:3100) + Grafana (:3003)"]
```

---

## Benchmark Evaluation & A/B Comparison (Measured Live — Golden Dataset 15 PR)

Đánh giá tự động bằng [run_eval.py](apps/api/benchmarks/run_eval.py) trên bộ [eval_dataset.json](apps/api/benchmarks/eval_dataset.json) (**8 PR lỗi thật Nhóm A** [12 expected findings], **4 PR bẫy sạch Nhóm B**, **3 CI Log fail Nhóm C**) kết nối trực tiếp với **AegisGate (`gemini-3.5-flash-lite` + Redis Cache, Chặng 1)**. Khớp lỗi theo tiêu chí chuẩn `file + canonical category + lệch <= ±3 dòng`.

### 1. A/B Comparison: LLM-only vs Hybrid (Before vs After Week 6 Tuning)

| Architecture / Phase | TP / FP / FN | Recall | Precision | F1 Score | Clean PR FPR (Nhóm B) | Avg Cost / PR (`X-Aegis-Cost-USD`) | Avg AegisGate Latency / PR (`X-Aegis-Latency-MS`) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Cách 1: LLM-only** ([results_llm_only.json](apps/api/benchmarks/results_llm_only.json)) | `8 / 0 / 4` | `66.7%` | `100.0%` | `80.0%` | `0/4 (0.0%)` | `$0.000083` (`$0.000998` tổng) | `3778.67 ms` |
| **Cách 2a: Hybrid Baseline — Trước Tuning** ([results_baseline.json](apps/api/benchmarks/results_baseline.json)) | `8 / 3 / 4` | `66.7%` | `72.7%` | `69.6%` | `1/4 (25.0%)` | `$0.000047` (`$0.000565` tổng) | `2463.17 ms` |
| **Cách 2b: Hybrid Tuned — Sau Tuning** ([results_tuned.json](apps/api/benchmarks/results_tuned.json)) | **`12 / 0 / 0`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`0/4 (0.0%)`** | **`$0.000015`** *(w/ AegisGate cache, `9` hits, `$0.000579` saved; `$0.000064` uncached)* | **`1498.92 ms`** |

- **Group C — CI Log Analyzer (3/3 ca: Next.js thiếu env, Pytest sai version `httpx`, Docker sai `COPY`):** đạt **100.0% Root-Cause Accuracy** và **100.0% Suspected-Commit SHA Accuracy**.
- **Anti-spam PR Review Output (Tuned):** phân tách **8 Inline Comments** (`CRITICAL`/`HIGH`, `confidence >= 0.75`) và **4 Summary Table entries** (`MEDIUM`/`LOW`).
- **Tối ưu chi phí thực tế:** Kiến trúc Hybrid lọc sẵn bằng static scanner nên **4/4 PR sạch (Nhóm B) tốn `$0.000000`** (`~30 ms` local scan) thay vì đốt tiền LLM như `LLM-only`; kết hợp AegisGate Semantic/Exact Cache giảm chi phí/PR **-81.9%** (`$0.000015` vs `$0.000083`) và độ trễ **-60.3%** (`1498.92 ms` vs `3778.67 ms`) trong khi nâng **Recall từ 66.7% → 100.0%**.

**Bullet tóm tắt cho CV (dựa đúng số liệu đo được):**
> *Xây dựng AI DevSecOps & PR Reviewer SaaS (`Next.js`, `FastAPI`, `Redis + ARQ`, `Semgrep/Trivy/Hadolint`) tích hợp `AegisGate LLM Gateway` + `Grafana Loki`; nâng **Recall từ 66.7% → 100.0%** và **Precision từ 72.7% → 100.0%** (`0%` Clean PR False Positive Rate) trên benchmark 15 PR, giảm **81.9% chi phí/PR** (với AegisGate Cache; **23.1% uncached**) và **60.3% latency** so với LLM-only.*

---

## Demo Screenshots (`apps/web`, `:3002`)

| Repository Security Overview (`localhost:3002`) | PR Scans & AI Review (`localhost:3002/scans`) |
| --- | --- |
| ![Repository Security Overview](docs/screenshots/01-repo-overview.jpg) | ![PR Scans & AI Review](docs/screenshots/02-pr-scans-ai.jpg) |

| CI Build Log Analyzer (`localhost:3002/ci-analyzer`) | Scanner Rules & Alerts (`localhost:3002/settings`) |
| --- | --- |
| ![CI Build Log Analyzer](docs/screenshots/03-ci-log-analyzer.png) | ![Scanner Rules & Alerts](docs/screenshots/04-rules-and-alerts.png) |

---

## Tính năng đã hoàn thiện (Tuần 3–6)

- **GitHub Webhook Idempotency & OAuth Multi-tenant:** Kiểm tra `X-Hub-Signature-256`, chống quét trùng lặp qua `X-GitHub-Delivery` + `(repository, pr_number, head_sha)` trên Redis/DB ([idempotency.py](apps/api/app/services/queue/idempotency.py)); đăng nhập **GitHub OAuth** hoặc **Demo Workspace Session** cô lập theo tenant.
- **Static Scanners + Noise Reduction Tuning:** Chạy song song **Semgrep** (kèm rule Infra `docker-compose.yml`, Auth `Depends()`, HTTP `timeout=`), **Trivy**, **Hadolint** qua **Redis + ARQ**; lọc nhiễu `tests/` / `fixtures/` / `*.lock` / `docs/`, gộp trùng chéo giữa các scanner ([runner.py](apps/api/app/services/scanners/runner.py)), chỉ comment inline cho `CRITICAL`/`HIGH` có `confidence >= 0.75` và gom các cảnh báo nhẹ vào **PR Summary Table**.
- **SaaS Plan & Quota Guard:** Giới hạn gói Free (**tối đa 2 repo & 20 PR/tháng**, HTTP `429` khi vượt) kèm thanh cảnh báo nâng cấp Pro ngay trên Next.js Dashboard ([quota.py](apps/api/app/core/quota.py)).
- **AI PR Review Agent & CI Log Analyzer (qua Chặng 1):** Cắt hunk `git diff` hoặc lọc dòng lỗi CI log + 5 commit gần nhất gửi sang AegisGate (`X-Aegis-Cost-USD`, `X-Aegis-Latency-MS`).
- **Observability & CI/CD:** Structured JSON log gắn `pr_id`, `scan_id`, `delivery_id` ([logging.py](apps/api/app/core/logging.py), [promtail-config.yml](infra/promtail/promtail-config.yml)) để truy vết lỗi scanner trên **Grafana Loki** (`:3100`) & Prometheus (`:9091`); CI (`ruff` + `pytest` + `next build`) và CD auto-deploy VPS.

---

## Khởi chạy nhanh & Chạy lại Benchmark

### Chế độ 1: Local Dev (API `:8002` + Web `:3002` nối sang AegisGate `:8000`)

1. **Backend API & Evaluation:**
   ```powershell
   cd apps/api
   .\.venv\Scripts\Activate.ps1
   ruff check app tests benchmarks
   pytest -v
   python benchmarks/run_eval.py --mode hybrid --out benchmarks/results_tuned.json
   uvicorn app.main:app --reload --port 8002
   ```
2. **Frontend Next.js:**
   ```powershell
   cd apps/web
   npm install
   npm run dev
   ```
   - Multi-tenant Console: http://localhost:3002
   - Swagger API Docs: http://localhost:8002/docs

### Chế độ 2: Full Production Stack bằng Docker Compose

```powershell
Copy-Item .env.example .env
# Điền AEGISGATE_API_KEY (Virtual Key tạo trên Chặng 1) vào .env
docker compose up --build -d
```

- Web Console: `http://localhost:3002`
- FastAPI Backend: `http://localhost:8002`
- Grafana (Prometheus + Loki Logs): `http://localhost:3003` (`admin` / `admin`)
- Prometheus: `http://localhost:9091` · Loki: `http://localhost:3100`

---

## Part of the AI Engineering & DevOps Ecosystem

| Chặng | Repository | Vai trò | Số liệu thực đo nổi bật |
| --- | --- | --- | --- |
| **01 / 03** | [`ai-gateway-guardrails`](https://github.com/Ducbao1309/ai-gateway-guardrails) | AI Gateway, PII/Injection Guardrails, L1/L2 Cache & Observability | `73.3%` Cache Hit Rate · `-99.8%` HIT latency (`12 ms`) · `~73.7%` cost saved |
| **02 / 03** | **[`ai-devsecops-reviewer`](https://github.com/Ducbao1309/ai-devsecops-reviewer)** *(hiện tại)* | Multi-tenant PR Security Reviewer & CI Log Analyzer (Dogfooding Chặng 3) | `100%` Recall/Precision/F1 (15 PR tuned) · `-81.9%` cost/PR vs LLM-only |
| **03 / 03** | [`ai-docflow-sme`](https://github.com/Ducbao1309/ai-docflow-sme) | Document OCR Grounding, Decimal Rule Engine, Billing & k3s/Terraform | **`100%`** Live Field Exact & Reconciliation F1 · **`$0.0003/page`** · `0/6` silent errors |
