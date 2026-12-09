# NexusAI — System Architecture

This document describes the technical architecture, storage layers, security boundaries, and failure-handling design of NexusAI.

---

## 1. High-Level Component Architecture

NexusAI uses a three-tier architecture separating browser presentation, authentication/persistence, and AI/risk computation:

```mermaid
flowchart TD
    subgraph Client["Frontend (React + Vite)"]
        UI["Dashboard, FindingsList, FindingDetailModal, KnowledgeBase, Chat"]
        API["src/api.ts (Axios + Bearer JWT)"]
        UI --> API
    end

    subgraph Gateway["Backend API Gateway (Node.js + Express 5)"]
        Auth["authMiddleware (JWT) & Rate Limiters"]
        Routes["Routes: /findings, /api/dashboard, /api/reports, /api/v2/rag, /api/risk, /api/remediation, /api/workflows"]
        DashSvc["DashboardService & ReportService (CSV/PDF)"]
        AIClient["AIServiceClient (X-Service-Key)"]
        Auth --> Routes
        Routes --> DashSvc
        Routes --> AIClient
    end

    subgraph DataNode["Node.js Storage"]
        Prisma["Prisma + SQLite (dev.db)"]
        Enrich["finding_enrichments.json"]
    end

    subgraph AIService["Python FastAPI AI Service (Internal)"]
        SecKey["verify_service_key (hmac.compare_digest)"]
        Orch["WorkflowOrchestrator"]
        Analyzer["VulnerabilityAnalyzer (Groq)"]
        RAG["DocumentProcessor + Embedder + ChromaVectorStore"]
        Risk["DeterministicRiskEngine (CVSS + EPSS)"]
        Rem["RemediationService"]
        Rev["WorkflowReviewService"]
        SecKey --> Orch
        Orch --> Analyzer
        Orch --> RAG
        Orch --> Risk
        Orch --> Rem
        Orch --> Rev
    end

    subgraph DataPy["Python Storage & External APIs"]
        Chroma["ChromaDB (./data/chroma)"]
        Reg["document_registry.json"]
        WFDB["SQLite WAL (workflows.db)"]
        Groq["Groq API (openai/gpt-oss-20b)"]
        Ext["FIRST EPSS, NVD, GitHub Advisories"]
    end

    API -->|"HTTPS + Bearer JWT"| Auth
    DashSvc --> Prisma
    DashSvc --> Enrich
    AIClient -->|"HTTP + X-Service-Key + owner_id"| SecKey
    RAG --> Chroma
    RAG --> Reg
    Orch --> WFDB
    Analyzer --> Groq
    Rem --> Groq
    Risk --> Ext
    RAG --> Ext
```

---

## 2. Layer Responsibilities

### 2.1 Frontend Architecture (`frontend/`)
- **Framework:** React 19 with TypeScript, Vite, Tailwind CSS, and Recharts.
- **Core Views:**
  - `Dashboard.tsx`: Real-time metrics (total findings, severity/priority distributions, remediation counts, trend charts) and CSV/PDF export triggers.
  - `FindingsList.tsx`: Searchable, filterable, sortable table of owner-scoped security findings.
  - `FindingDetailModal.tsx`: Displays finding metadata, deterministic CVSS/EPSS/business risk breakdown, RAG-grounded remediation plan, and the 5-stage Security Workflow runner.
  - `KnowledgeBase.tsx`: Upload PDF, TXT, Markdown, JSON, and SARIF 2.1.0 documents; sync NVD CVEs and GitHub Security Advisories; inspect or delete owner-scoped documents.
  - `Chat.tsx`: Grounded RAG Q&A and streaming security chat.
- **API Client (`frontend/src/api.ts`):** Attaches `Authorization: Bearer <token>` on every request via an Axios request interceptor.

### 2.2 Node.js Backend Responsibilities (`backend/`)
- **Authentication & Authorization (`backend/src/index.ts`):**
  - Issues JWTs on `POST /auth/login` (supporting `ADMIN_USERNAME`/`ADMIN_PASSWORD` and `AUTH_USERS`).
  - Fails closed at startup if `NODE_ENV=production` and `JWT_SECRET` or `ADMIN_PASSWORD` are left at defaults.
  - Enforces `authMiddleware` across `/findings/*`, `/api/dashboard/*`, `/api/reports/*`, `/api/v2/rag/*`, `/api/rag/*`, `/api/risk/*`, `/api/remediation/*`, and `/api/workflows/*`.
- **Owner Derivation:** Extracts `owner_id` solely from `req.user.username` inside the verified JWT and rejects client-supplied `owner_id` fields to prevent cross-tenant spoofing.
- **Database & Dashboard Aggregation:** Uses Prisma (`dev.db`) and `DashboardService` (`finding_enrichments.json`) to store findings, ownership mappings, audit logs, and risk/remediation enrichments.
- **Report Export (`backend/src/services/reportService.ts`):** Generates CSV exports with formula-injection neutralization (prefixing cells starting with `=`, `+`, `-`, `@`, tab, or CR with `'`) and PDF reports via `pdfkit`.
- **Service Proxy (`backend/src/services/aiClient.ts`):** Communicates with FastAPI over HTTP using `X-Service-Key`, handling timeouts, retries/error mapping (`503`, `504`, `429`, `502`).

### 2.3 Python FastAPI AI Service Responsibilities (`ai-service/`)
- **Internal Auth (`ai-service/app/security.py`):** Every `/api/v1/*` endpoint requires `X-Service-Key` validated with `hmac.compare_digest`.
- **Schema Validation (`ai-service/app/schemas/`):** Strict Pydantic v2 models (`extra="forbid"`, bounded field lengths) validate all inputs and LLM outputs.
- **LLM Integration (`ai-service/app/services/groq_client.py`):** Uses `AsyncGroq` with `openai/gpt-oss-20b`, structured JSON schema mode (with automatic fallback to `json_object` if needed), and explicit timeouts.
- **RAG & Ingestion:** `DocumentProcessor`, `SarifParser`, `AdvisorySyncService`, `EmbeddingService` (`BAAI/bge-small-en-v1.5`), `ChromaVectorStore`, and `DocumentRegistry`.
- **Deterministic Risk Engine:** `cvss_service.py`, `epss_client.py`, `risk_engine.py`, and optional `risk_explainer.py`.
- **Workflow Orchestration:** `WorkflowOrchestrator`, `WorkflowReviewService`, and `WorkflowStore`.

---

## 3. Database & Storage Architecture

| Store | Technology | Location | Purpose |
| :--- | :--- | :--- | :--- |
| **App & Findings DB** | SQLite + Prisma | `backend/prisma/dev.db` | Findings (`SecurityFinding`), audit logs (`AuditLog`), conversations, inference logs |
| **Finding Enrichments** | JSON Store | `backend/data/finding_enrichments.json` | Owner mappings, saved deterministic risk assessments, and structured remediation outputs |
| **Vector Store** | ChromaDB (Persistent) | `ai-service/data/chroma/` | 384-dim normalized embeddings (`BAAI/bge-small-en-v1.5`) + chunk metadata (`owner_id`, `document_id`, `cve_ids`) |
| **Document Registry** | JSON Store | `ai-service/data/document_registry.json` | Document inventory, file hashes (deduplication), chunk counts, and extraction status per owner |
| **Workflow State DB** | SQLite (WAL mode) | `ai-service/data/workflows.db` | Persisted `WorkflowState` JSON, stage records, status, timestamps, and `(owner_id, idempotency_key)` uniqueness |

---

## 4. Five-Stage Workflow Orchestration & Data Flow

```mermaid
sequenceDiagram
    autonumber
    participant FE as React UI
    participant Node as Node.js Backend
    participant Py as FastAPI WorkflowOrchestrator
    participant Groq as Groq LLM
    participant Chroma as ChromaDB
    participant EPSS as FIRST EPSS API
    participant DB as SQLite (workflows.db)

    FE->>Node: POST /api/workflows/security-analysis (Bearer JWT)
    Node->>Node: Verify JWT -> extract owner_id
    Node->>Py: POST /api/v1/workflows/security-analysis (X-Service-Key)
    Py->>DB: Check (owner_id, idempotency_key)
    alt Cached completed run exists
        DB-->>Py: Return persisted WorkflowState (duplicate_prevented=true)
    else New workflow run
        Py->>DB: Save RUNNING state
        Py->>Groq: Stage 1: Triage (structured JSON)
        Py->>Chroma: Stage 2: Embed query & retrieve owner-scoped chunks
        Py->>EPSS: Stage 3: Fetch EPSS probability + compute CVSS/Business Risk
        Py->>Groq: Stage 4: Generate RAG-grounded remediation
        Py->>Py: Stage 5: Independent review & status check
        Py->>DB: Save COMPLETED or NEEDS_REVIEW state
    end
    Py-->>Node: WorkflowState JSON
    Node->>Node: Write AuditLog entry
    Node-->>FE: WorkflowState JSON
```

---

## 5. Security Boundaries & Failure Handling

### Security Boundaries
1. **Network Boundary:** `ai-service` binds to `127.0.0.1:8000` in local dev and is `expose`-only (no public host port) on the internal Docker network in `docker-compose.yml`.
2. **Secret Isolation:** `GROQ_API_KEY` lives exclusively in `ai-service/.env`; `JWT_SECRET` lives exclusively in `backend/.env`; `X-Service-Key` authenticates backend-to-AI calls.
3. **Tenant Isolation:** Every SQLite/Prisma finding query, ChromaDB vector query (`where={"owner_id": owner_id}`), document deletion, and workflow lookup (`GET /api/workflows/:workflowId`) enforces `owner_id` ownership.
4. **Input & Output Hardening:**
   - Security headers (`nosniff`, `DENY`, `no-referrer`, `no-store`) and `express-rate-limit`.
   - File upload size limits (`5 MB`), extension allowlists, and path-traversal filename sanitization.
   - Untrusted-data delimiters around retrieved chunks and finding descriptions to mitigate prompt injection.
   - CSV formula neutralization and PDF text sanitization on report export.

### Failure Handling
- **Transient LLM Errors:** `WorkflowOrchestrator._run_with_retry` retries `GroqTimeoutError` and `GroqRateLimitError` once before marking the stage `FAILED`.
- **Partial-Failure Resilience:** If Triage, Research, Risk, or Remediation fails, subsequent stages continue with available context or safe fallbacks, and the independent review stage marks the overall workflow `NEEDS_REVIEW` (persisted in `workflows.db` for inspection).
- **Upstream Errors:** Node.js maps Python timeouts to `504`, rate limits to `429`, unavailable service/missing credentials to `503`, and malformed upstream responses to `502` without exposing stack traces or API keys.

