# AI DevSecOps & PR Reviewer SaaS (Project 02 / 03)

> **Hệ sinh thái AI Engineering & DevOps (Chặng 2/3)** · **Bilingual README (Tiếng Việt / English)**
>
> **VI:** Trợ lý bảo mật mã nguồn tự động (SaaS multi-tenant) cho đội dev. Mỗi khi có **Pull Request** mới trên GitHub, hệ thống tự chạy **Semgrep + Trivy + Hadolint**, lọc nhiễu thông minh, gửi đúng đoạn code thay đổi (`git diff`) qua **AegisGate (Chặng 1)** để AI giải thích lỗ hổng + đề xuất cách sửa ngay dưới dòng code lỗi, đồng thời **phân tích CI Build Log lỗi** và gửi cảnh báo về **Slack / Discord / Telegram**.
>
> **EN:** Multi-tenant automated PR security reviewer & CI log analyzer. Runs **Semgrep, Trivy, and Hadolint** via **Redis + ARQ**, cuts noise via path filtering + cross-tool deduplication + confidence thresholding (`>= 0.75`), routes only minimal `git diff` hunks through **AegisGate (Project 01)** for inline fix suggestions, diagnoses failed CI build logs, and tracks scanner traces on **Grafana Loki + Prometheus**.

Architecture deep dive: [docs/architecture.md](docs/architecture.md)

---

## 1. Dự án này dùng để làm gì? / What Problem Does It Solve?

| Vấn đề thực tế (Real-world Problem) | Cách AI DevSecOps giải quyết (How It Helps) |
| --- | --- |
| Developer ngại đọc hàng trăm cảnh báo bảo mật lặp lại từ nhiều công cụ khác nhau. | **Lọc nhiễu + gộp trùng chéo (Cross-tool Dedup):** bỏ qua `tests/`/`fixtures/`/`docs/`, chỉ comment inline cho lỗi `CRITICAL`/`HIGH` có `confidence >= 0.75`; lỗi nhẹ gom vào bảng Summary. |
| Đưa cả file code cho LLM review vừa tốn tiền, vừa dễ sót lỗi hoặc báo oan. | **Hybrid Static-First + AI Explain:** công cụ tĩnh quét trước (`$0` trên PR sạch!) → chỉ khi có lỗi mới nhờ AegisGate giải thích & đề xuất bản vá. |
| CI/CD fail đỏ với hàng nghìn dòng log khó tìm nguyên nhân. | **CI Log Analyzer:** gom đoạn lỗi + 5 commit gần nhất để chỉ ra **nguyên nhân gốc (root cause)** và **commit nghi phạm**. |
| GitHub bắn lại webhook làm quét lặp, hoặc người dùng Free spam tài nguyên. | **Webhook Idempotency** (`X-GitHub-Delivery` + `(repo, pr, sha)`) + **Free Plan Quota** (2 repo & 20 PR/tháng, trả `HTTP 429` khi vượt). |

**Ví dụ thực tế (Dogfooding):** Chính dự án **02** này đã quét tự động toàn bộ mã nguồn của **Project 03 (`ai-docflow-sme`)** gồm `apps/`, `infra/k3s/`, và `infra/terraform/` → đạt **`100.0/100`** (`0` cảnh báo `CRITICAL/HIGH/MEDIUM/LOW`).

---

## 2. Kiến trúc hệ thống / System Architecture

```mermaid
flowchart LR
    GH["GitHub Webhook / PR & CI Log"] --> API["FastAPI Control Plane (:8002)<br/>HMAC · Idempotency · Quota"]
    API --> Q["Redis + ARQ Worker"]
    Q --> S["Semgrep + Trivy + Hadolint<br/>Noise Filter + Cross-tool Dedup"]
    S --> AG["AegisGate (Project 01 :8000)<br/>PII Guardrails + Cache"]
    AG --> PR["GitHub Inline PR Review<br/>+ Slack / Discord / Telegram"]
    API --> OBS["Prometheus (:9091) + Loki (:3100) + Grafana (:3003)"]
```

---

## 3. Benchmark thực đo & So sánh A/B (Golden Dataset — 15 PR)

Đo tự động bằng [run_eval.py](apps/api/benchmarks/run_eval.py) trên bộ [eval_dataset.json](apps/api/benchmarks/eval_dataset.json) (**8 PR lỗi thật Nhóm A** [12 expected findings], **4 PR bẫy sạch Nhóm B**, **3 CI Log lỗi Nhóm C**) kết nối **AegisGate (`gemini-3.5-flash-lite` + Redis Cache)**. Tiêu chí khớp: `file + canonical category + lệch <= ±3 dòng`.

| Kiến trúc / Giai đoạn (Architecture / Phase) | TP / FP / FN | Recall | Precision | F1 | Clean PR FPR (Nhóm B) | Avg Cost / PR | Avg Latency / PR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Cách 1: LLM-only** ([results_llm_only.json](apps/api/benchmarks/results_llm_only.json)) | `8 / 0 / 4` | `66.7%` | `100.0%` | `80.0%` | `0/4 (0.0%)` | `$0.000083` (`$0.000998` tổng) | `3778.67 ms` |
| **Cách 2a: Hybrid Baseline — Trước Tuning** ([results_baseline.json](apps/api/benchmarks/results_baseline.json)) | `8 / 3 / 4` | `66.7%` | `72.7%` | `69.6%` | `1/4 (25.0%)` | `$0.000047` (`$0.000565` tổng) | `2463.17 ms` |
| **Cách 2b: Hybrid Tuned — Sau Tuning** ([results_tuned.json](apps/api/benchmarks/results_tuned.json)) | **`12 / 0 / 0`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`0/4 (0.0%)`** | **`$0.000015`** *(w/ cache, `9` hits; `$0.000064` uncached)* | **`1498.92 ms`** |

- **Group C — CI Log Analyzer (3/3 ca: Next.js thiếu env, Pytest sai version `httpx`, Docker sai `COPY`):** **`100.0%` Root-Cause Accuracy** & **`100.0%` Suspected-Commit SHA Accuracy**.
- **Anti-spam Output (Tuned):** tách **`8` Inline Comments** (`CRITICAL`/`HIGH`, `confidence >= 0.75`) và **`4` Summary Table entries** (`MEDIUM`/`LOW`).
- **Tối ưu chi phí thực tế:** `4/4` PR sạch tốn **`$0.000000`** (~30 ms local scan); kết hợp AegisGate Cache giảm **`-81.9%` chi phí/PR** (`$0.000015` vs `$0.000083`) và **`-60.3%` độ trễ** (`1498.92 ms` vs `3778.67 ms`) so với `LLM-only`.

---

## 4. Ảnh chụp màn hình Demo / Demo Screenshots (`apps/web`, `:3002`)

| Repository Security Overview (`localhost:3002`) | PR Scans & AI Review (`localhost:3002/scans`) |
| --- | --- |
| ![Repository Security Overview](docs/screenshots/01-repo-overview.jpg) | ![PR Scans & AI Review](docs/screenshots/02-pr-scans-ai.jpg) |

| CI Build Log Analyzer (`localhost:3002/ci-analyzer`) | Scanner Rules & Alerts (`localhost:3002/settings`) |
| --- | --- |
| ![CI Build Log Analyzer](docs/screenshots/03-ci-log-analyzer.png) | ![Scanner Rules & Alerts](docs/screenshots/04-rules-and-alerts.png) |

---

## 5. Khởi chạy nhanh / Quick Start

### Cách 1: Local Dev (Nhẹ, chạy ngay — nối AegisGate `:8000` nếu bật)
```powershell
cd apps/api
.\.venv\Scripts\Activate.ps1
ruff check app tests benchmarks
pytest -v
python benchmarks/run_eval.py --mode hybrid --out benchmarks/results_tuned.json
uvicorn app.main:app --reload --port 8002
```
```powershell
cd apps/web
npm install
npm run dev
```
- Web Console: `http://localhost:3002` · Swagger API: `http://localhost:8002/docs`

### Cách 2: Docker Compose (Full Stack + Grafana Loki)
```powershell
Copy-Item .env.example .env
# Điền AEGISGATE_API_KEY (Virtual Key tạo trên Chặng 1) vào .env
docker compose up --build -d
```
- Web: `http://localhost:3002` · API: `http://localhost:8002` · Grafana (Prometheus + Loki): `http://localhost:3003` (`admin` / `admin`) · Prometheus: `http://localhost:9091` · Loki: `http://localhost:3100`

---

## Part of the AI Engineering & DevOps Ecosystem

| Chặng | Repository | Công dụng ngắn gọn / Role | Số liệu thực đo nổi bật / Verified Highlights |
| --- | --- | --- | --- |
| **01 / 03** | [`ai-gateway-guardrails`](https://github.com/Ducbao1309/ai-gateway-guardrails) | Cổng kiểm soát AI, che PII, chặn Injection, cache & Grafana | **`73.3%`** Cache Hit Rate · **`-99.8%`** HIT latency (`12 ms`) · **`~73.7%`** cost saved |
| **02 / 03** | **[`ai-devsecops-reviewer`](https://github.com/Ducbao1309/ai-devsecops-reviewer)** *(hiện tại)* | Bot tự động quét bảo mật PR & phân tích CI log lỗi | **`100%`** Recall/Precision/F1 (15 PR tuned) · **`-81.9%`** cost/PR vs LLM-only |
| **03 / 03** | [`ai-docflow-sme`](https://github.com/Ducbao1309/ai-docflow-sme) · [Live Demo](https://ai-docflow-sme.vercel.app) | Đọc & đối soát hóa đơn/PO có khung highlight `bbox`, Billing & k3s | **`100%`** Live Field Exact & Reconciliation F1 · **`$0.0003/page`** · `0/6` silent errors |
