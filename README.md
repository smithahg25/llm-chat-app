# NexusAI — Security Vulnerability Copilot & Agentic RAG Platform

NexusAI is a full-stack AI security engineering application that helps developers and security analysts triage vulnerability findings, retrieve grounded security guidance from a multi-format knowledge base, calculate deterministic risk scores, and generate evidence-backed remediation plans.

---

## 1. Problem Statement & Why NexusAI Was Built

Security scanners (SAST, DAST, SCA, SARIF reports) generate large volumes of findings, but raw scanner output rarely answers the questions developers need most:

- *What is actually wrong in this code?*
- *How likely is it to be exploited in practice?*
- *Which findings matter most given our business context?*
- *How should we fix it cleanly, and how do we verify the fix?*

Relying purely on a raw LLM prompt creates hallucinations, unverified severity guesses, and data-isolation risks. NexusAI was built to combine **deterministic security engineering** (CVSS v3.1/v4.0, FIRST EPSS, explicit business-context weights) with **grounded Retrieval-Augmented Generation (RAG)** and a **controlled 5-stage AI workflow** behind strict authentication and multi-tenant isolation.

---

## 2. Key Features

- **Structured Vulnerability Triage:** Uses Groq (`openai/gpt-oss-20b`) with strict Pydantic JSON schema validation (`VulnerabilityAnalysisResponse`) to produce summary, root cause, impact, exploitation conditions, remediation, and validation steps.
- **Local RAG & Multi-Format Security Knowledge Base:** Ingests **PDF, TXT, Markdown, JSON, and SARIF 2.1.0** files plus **NVD** and **GitHub Security Advisories**, embeds chunks locally using `BAAI/bge-small-en-v1.5`, and stores them in persistent **ChromaDB** with owner-level isolation.
- **Deterministic Risk Assessment Engine:** Evaluates **CVSS v3.1 & v4.0** vectors (`cvss` library), fetches live **FIRST EPSS** exploitation probability, applies business-context weights and capped compensating-control reductions, and separates official CVSS/EPSS metrics from the internal composite risk score.
- **Evidence-Backed AI Remediation:** Generates step-by-step code remediation plans grounded in retrieved RAG chunks, filters out fabricated citations, and flags `NEEDS_REVIEW` when code or knowledge evidence is insufficient.
- **Controlled 5-Stage Security Workflow Orchestration:** Coordinates `Triage -> Research -> Risk Assessment -> Remediation -> Review` with transient-error retries, partial-failure resilience, SQLite WAL state persistence (`workflows.db`), and idempotency-key deduplication.
- **Security Dashboard & Report Exports:** Real-time metrics, severity/priority distributions, trend analytics, and downloadable **CSV** (with spreadsheet formula-injection neutralization) and **PDF** (`pdfkit`) reports.
- **Multi-User Isolation & Security Hardening:** JWT authentication, `X-Service-Key` internal service authentication, per-owner filtering across SQLite/Prisma and ChromaDB, rate limiting, CORS allowlisting, and security response headers.

---

## 3. Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 19, TypeScript, Vite, Tailwind CSS, Recharts, Lucide Icons, Sonner |
| **API Gateway / Backend** | Node.js, Express 5, TypeScript, Prisma ORM, SQLite (`better-sqlite3`), JWT (`jsonwebtoken`), `express-rate-limit`, `multer`, `pdfkit`, Pino |
| **AI & Risk Microservice** | Python 3.12, FastAPI, Pydantic v2, Uvicorn, Groq SDK (`openai/gpt-oss-20b`), `sentence-transformers` (`BAAI/bge-small-en-v1.5`), ChromaDB, `pypdf`, `cvss`, `httpx` |
| **Testing & Verification** | `pytest`, `pytest-asyncio`, Node.js `tsx` test suites, `playwright-core` (Chromium E2E), `oxlint` |
| **Deployment** | Docker, Docker Compose (internal-only `ai-service` network boundary) |

---

## 4. Architecture Diagram

```mermaid
flowchart LR
    User["Developer / Analyst (Browser)"] -->|"HTTPS / JWT"| FE["React + Vite Frontend (:5173)"]
    FE -->|"REST API + Bearer JWT"| BE["Node.js + Express Backend (:3001)"]
    BE -->|"Prisma ORM"| SQLite["SQLite (dev.db)"]
    BE -->|"X-Service-Key + owner_id"| PY["Python FastAPI AI Service (:8000, internal)"]
    PY -->|"Local Embeddings (BAAI/bge-small-en-v1.5)"| Chroma["ChromaDB (./data/chroma)"]
    PY -->|"Workflow State & Idempotency"| WFDB["SQLite WAL (workflows.db)"]
    PY -->|"Structured JSON Outputs"| Groq["Groq API (openai/gpt-oss-20b)"]
    PY -->|"EPSS / Advisories"| Ext["FIRST EPSS, NVD, GitHub Advisories"]
```

For a deeper breakdown of components, schemas, and failure boundaries, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 5. Complete Request Flow (React → Node.js → Python)

1. **Authentication:** The user logs in via `POST /auth/login`. Node.js verifies credentials and issues a signed JWT containing `username`.
2. **Frontend Request:** The React UI sends an authenticated request (e.g., `POST /api/workflows/security-analysis`) with `Authorization: Bearer <token>`.
3. **Node.js Gateway:** Express `authMiddleware` validates the JWT, derives `owner_id` strictly from `req.user.username` (rejecting any client-supplied `owner_id` spoofing), validates input fields, and forwards the payload to FastAPI with `X-Service-Key`.
4. **Python FastAPI Service:** `verify_service_key` validates `X-Service-Key` using constant-time comparison (`hmac.compare_digest`), Pydantic validates the request schema, and the service executes the operation scoped to `owner_id`.
5. **Response & Audit:** FastAPI returns typed JSON to Node.js, which logs an audit entry in SQLite and returns the sanitized response to React.

---

## 6. Five-Stage Security Workflow

The `WorkflowOrchestrator` (`ai-service/app/services/workflow_orchestrator.py`) executes a bounded, allowlisted pipeline (`REGISTERED_TOOLS`):

1. **Triage (`triage_analyze`):** Classifies the finding with Groq into a structured `VulnerabilityAnalysisResponse` and builds a targeted research query.
2. **Research (`rag_retrieve`):** Embeds the query with `BAAI/bge-small-en-v1.5` and retrieves top-$k$ owner-scoped chunks from ChromaDB above the similarity threshold (`0.35`).
3. **Risk Assessment (`risk_assess`):** Runs the deterministic `DeterministicRiskEngine` using CVSS v3.1/v4.0, live FIRST EPSS probability, business context, and compensating controls.
4. **Remediation (`remediate_generate`):** Generates an actionable, code-level remediation plan grounded in the finding snippet and retrieved RAG chunks, filtering out any ungrounded citations.
5. **Independent Review (`independent_review`):** Verifies stage completeness, evidence grounding, and missing information. If any core stage failed or evidence is insufficient, the workflow completes as `NEEDS_REVIEW` rather than silently succeeding.

All workflow runs are persisted in SQLite (`WorkflowStore`) with `idempotency_key` deduplication and can be inspected via `GET /api/workflows` and `GET /api/workflows/:workflowId`.

---

## 7. RAG Architecture & Retrieval Details

- **Document Processing:** `DocumentProcessor` normalizes text, extracts PDF pages (`pypdf`), flattens JSON, and parses **SARIF 2.1.0** runs (`sarif_parser.py`). Documents are split into overlapping chunks (`rag_chunk_size=500`, `rag_chunk_overlap=80`).
- **Embedding Model:** `BAAI/bge-small-en-v1.5` running locally via `sentence-transformers` (384-dimensional normalized vectors, CPU by default).
- **Vector Database:** Persistent **ChromaDB** (`./data/chroma`, collection `nexusai_security_docs`) storing chunk embeddings alongside metadata (`owner_id`, `document_id`, `title`, `source`, `cve_ids`).
- **Retrieval & Filtering:** Queries filter strictly by `where={"owner_id": owner_id}` and discard results below `rag_similarity_threshold` (`0.35`).
- **Prompt Injection Defense:** Retrieved document chunks and finding fields are wrapped as untrusted data blocks with explicit system instructions forbidding instruction execution from document text.

---

## 8. Deterministic CVSS / EPSS Risk Assessment

Unlike LLM-guessed severity scores, NexusAI computes risk deterministically (`ai-service/app/services/risk_engine.py`):

- **Technical Severity (40% weight):** Derived from CVSS v3.1 or v4.0 base score (`cvss` library).
- **Exploitation Likelihood (25% weight):** Derived from **FIRST EPSS** `epss_probability` (cached with TTL; EPSS `percentile` is preserved separately as relative-ranking metadata).
- **Business Impact (35% weight):** Derived from `asset_criticality`, `internet_exposure`, `data_sensitivity`, and `production_status`.
- **Compensating Controls:** Explicit, bounded effectiveness deductions (never blanket magic numbers) that apply only when controls are applicable.
- **Transparency:** Official CVSS score, EPSS probability, EPSS percentile, retrieval timestamp, and internal composite score (`0–100`) are all returned separately.

---

## 9. Authentication & Multi-User Isolation

- **User → Backend:** Bearer JWT (`jsonwebtoken`), with rate-limited `/auth/login` (20 requests / 15 min) and `/api/*` (200 requests / min).
- **Backend → AI Service:** Shared `X-Service-Key` secret; `ai-service` is bound to `127.0.0.1` locally and internal-only in `docker-compose.yml`.
- **Owner Isolation:** `owner_id` is derived exclusively from the verified JWT on Node.js. Both SQLite/Prisma finding queries (`DashboardService`, `/findings/*`), ChromaDB vector searches/deletions, and `WorkflowStore` lookups enforce `owner_id` filtering.

---

## 10. Installation & Local Setup

### Prerequisites
- Node.js 20+ and npm
- Python 3.12+
- A Groq API key ([console.groq.com](https://console.groq.com))

### 1. Configure Environment Variables

Copy the example files and populate secrets:

```bash
cp backend/.env.example backend/.env
cp ai-service/.env.example ai-service/.env
```

Generate a shared service key (`openssl rand -hex 32`) and set it as both `AI_SERVICE_API_KEY` in `backend/.env` and `SERVICE_API_KEY` in `ai-service/.env`. Set `GROQ_API_KEY` only in `ai-service/.env`.

### 2. Start Python AI Service

```bash
cd ai-service
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 3. Start Node.js Backend

```bash
cd backend
npm install
npx prisma generate
npx prisma db push
npm run dev
```

### 4. Start React Frontend

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser.

---

## 11. Environment Variable Configuration

| File | Key Variables | Purpose |
| :--- | :--- | :--- |
| `backend/.env` | `PORT`, `DATABASE_URL`, `JWT_SECRET`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `AUTH_USERS`, `CORS_ORIGIN`, `AI_SERVICE_URL`, `AI_SERVICE_API_KEY` | Express server, SQLite path, JWT & user auth, strict CORS allowlist, internal AI service client |
| `ai-service/.env` | `HOST`, `PORT`, `SERVICE_API_KEY`, `GROQ_API_KEY`, `GROQ_MODEL`, `CHROMA_PERSIST_DIRECTORY`, `DOCUMENT_REGISTRY_PATH`, `WORKFLOW_DB_PATH`, `RAG_SIMILARITY_THRESHOLD` | FastAPI binding, service auth, Groq LLM config, ChromaDB & SQLite workflow persistence |

See [DEPLOYMENT.md](DEPLOYMENT.md) for Docker Compose and production hardening instructions.

---

## 12. Testing Instructions

```bash
# 1. Python AI Service unit & integration tests (48 tests)
cd ai-service && .venv/bin/pytest -v

# 2. Node.js backend route & security hardening tests (7 test suites)
cd backend && for f in src/routes/*.test.ts; do npx tsx "$f" || exit 1; done

# 3. TypeScript builds & frontend lint
npm run build --prefix backend
npm run build --prefix frontend
npm run lint --prefix frontend

# 4. Playwright E2E test (requires running backend, ai-service, frontend, and Chrome)
node frontend/e2e/copilot.e2e.mjs
```

---

## 13. Demo & Portfolio Documentation

- **Live Walkthrough Script:** [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md)
- **System Architecture Deep-Dive:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Resume & Recruiter Summary:** [docs/RESUME_PROJECT.md](docs/RESUME_PROJECT.md)
- **AI Engineer Interview Prep:** [docs/INTERVIEW_PREPARATION.md](docs/INTERVIEW_PREPARATION.md)
- **Personal Learning Audit:** [docs/WHAT_I_LEARNED.md](docs/WHAT_I_LEARNED.md)

---

## 14. Known Limitations & Future Improvements

- **Single-Node Storage:** Uses SQLite (`dev.db` and `workflows.db`) and local ChromaDB; horizontal multi-replica scaling would require migrating to PostgreSQL + pgvector or a managed vector store and shared object storage.
- **Static Auth Configuration:** Current login relies on environment-configured credentials (`ADMIN_USERNAME`/`ADMIN_PASSWORD` and `AUTH_USERS`) rather than an external OIDC/SSO provider or database-backed user registration with MFA.
- **LLM Latency & External APIs:** End-to-end workflows depend on Groq API availability and FIRST EPSS network reachability (mitigated with retries and `NEEDS_REVIEW` fallback states).
- **Human-in-the-Loop Required:** NexusAI is an analyst/developer copilot—it does not autonomously apply code patches or guarantee 100% vulnerability detection.
