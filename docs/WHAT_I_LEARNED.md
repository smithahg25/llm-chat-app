# NexusAI — Learning Audit (`WHAT_I_LEARNED.md`)

A structured audit of the Python, AI/LLM, RAG, backend, security, and architecture concepts applied in NexusAI, plus honest gaps to study next.

---

## 1. Python & FastAPI Concepts

| Concept | What It Means | Why It Is Used | Where Implemented | Simple Example | Interview Takeaway |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Async / Await** | Non-blocking I/O concurrency on an event loop | Prevents LLM & EPSS HTTP calls from blocking FastAPI | `ai-service/app/services/groq_client.py`, `epss_client.py`, `workflow_orchestrator.py` | `await self.analyzer.analyze(req)` | Explain when `async` helps (network I/O) vs CPU-bound embedding work |
| **Pydantic v2 Schemas** | Runtime type validation and JSON serialization | Enforces strict input bounds and LLM output structure | `ai-service/app/schemas/*.py`, `config.py` | `model_config = ConfigDict(extra="forbid")` | Explain how `extra="forbid"` blocks unexpected fields and spoofing |
| **Dependency Injection** | Supplying services (`Settings`, `WorkflowOrchestrator`) via `Depends()` | Enables clean testing via `app.dependency_overrides` | `ai-service/app/routers/*.py` | `orchestrator: WorkflowOrchestrator = Depends(...)` | Explain how tests swap real Groq/Chroma for mocks without changing routes |

---

## 2. AI, LLM & RAG Concepts

| Concept | What It Means | Why It Is Used | Where Implemented | Simple Example | Interview Takeaway |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Structured JSON Outputs** | Constraining an LLM to emit schema-compliant JSON | Makes LLM output safe for UI rendering and DB storage | `ai-service/app/services/groq_client.py` | `response_format={"type": "json_schema", ...}` with `json_object` fallback | Explain why schema validation + fallback prevents parser crashes |
| **Local Dense Embeddings** | Converting text into 384-dim vectors locally | Avoids external embedding API costs and keeps data local | `ai-service/app/services/embedding_service.py` | `BAAI/bge-small-en-v1.5` via `SentenceTransformer` | Explain cosine similarity on normalized vectors |
| **Chunking & Overlap** | Splitting docs into ~500-char windows with 80-char overlap | Fits embedding limits without severing boundary context | `ai-service/app/services/document_processor.py` | `rag_chunk_size=500`, `rag_chunk_overlap=80` | Explain the tradeoff between too-small chunks (lost context) and too-large chunks (diluted similarity) |
| **Similarity Thresholding** | Filtering retrieved chunks below a minimum score (`0.35`) | Prevents irrelevant chunks from misleading the LLM | `ai-service/app/services/rag_chat.py`, `remediation_service.py` | Dropping chunks with `score < 0.35` and returning insufficient-evidence | Explain how thresholds reduce hallucination |
| **Citation Verification** | Checking LLM-cited chunk IDs against actual retrieved IDs | Stops the model from inventing fake evidence citations | `ai-service/app/services/remediation_service.py` | Filtering `evidence_sources_used` to `retrieved_ids` | Explain why post-generation verification is essential even with RAG |
| **Prompt Injection Defense** | Separating system instructions from untrusted retrieved text | Stops malicious doc text from hijacking LLM behavior | `vulnerability_analyzer.py`, `rag_chat.py`, `remediation_service.py` | Wrapping chunks in untrusted-data delimiters | Explain why RAG expands the prompt-injection attack surface |

---

## 3. Backend, Architecture & Orchestration Concepts

| Concept | What It Means | Why It Is Used | Where Implemented | Simple Example | Interview Takeaway |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Dual-Backend Gateway** | Express gateway in front of internal Python AI service | Separates user auth/CRUD from Python ML/RAG stack | `backend/src/index.ts`, `backend/src/services/aiClient.ts` | Node verifies JWT, then sends `X-Service-Key` to FastAPI | Explain why internal AI services shouldn't be exposed directly to browsers |
| **Controlled Workflow Orchestration** | Fixed multi-stage pipeline with allowlisted tools | Balances LLM reasoning with deterministic control | `ai-service/app/services/workflow_orchestrator.py` | `REGISTERED_TOOLS` + 5 sequential stages | Explain when deterministic workflows beat open-ended autonomous agents |
| **SQLite WAL & Idempotency** | Persisting workflow state & deduplicating by key | Survives restarts and prevents duplicate LLM charges | `ai-service/app/services/workflow_store.py` | Unique index on `(owner_id, idempotency_key)` | Explain `duplicate_prevented=True` and WAL concurrency benefits |
| **Partial-Failure Resilience** | Continuing pipeline and flagging `NEEDS_REVIEW` on errors | Avoids losing completed stages when one external call fails | `workflow_orchestrator.py`, `workflow_review.py` | Marking `NEEDS_REVIEW` if Groq or EPSS fails | Explain graceful degradation in multi-step AI systems |

---

## 4. Security & Risk Concepts

| Concept | What It Means | Why It Is Used | Where Implemented | Simple Example | Interview Takeaway |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Deterministic CVSS + EPSS** | Calculating risk with `cvss` + FIRST EPSS + business weights | LLMs cannot do repeatable, auditable risk math | `ai-service/app/services/risk_engine.py`, `epss_client.py` | `0.40 * CVSS + 0.25 * EPSS + 0.35 * Business` | Explain why EPSS probability (likelihood) differs from EPSS percentile (rank) |
| **Tenant / Owner Isolation** | Scoping every DB, vector, and workflow query to `owner_id` | Prevents cross-user data leaks (IDOR) | `backend/src/index.ts`, `dashboardService.ts`, `vector_store.py`, `workflow_store.py` | `where={"owner_id": owner_id}` in ChromaDB | Walk through how `owner_id` comes strictly from the verified JWT |
| **CSV Formula Neutralization** | Prefixing spreadsheet formula characters (`=`, `+`, `-`, `@`) | Prevents CSV injection when analysts open exports in Excel | `backend/src/services/reportService.ts` | `=cmd` -> `'=cmd` | Explain why raw finding titles can be weaponized in CSV exports |
| **Constant-Time Secret Check** | Using `hmac.compare_digest` for `X-Service-Key` | Prevents timing side-channel attacks on service auth | `ai-service/app/security.py` | `hmac.compare_digest(x_service_key, expected)` | Explain why `==` leaks prefix match timing |

---

## 5. Topics Not Yet Demonstrated (Learning Gaps to Study Next)

1. **Retrieval Evaluation Metrics (Recall@k, MRR, NDCG, Faithfulness):** NexusAI uses similarity thresholds and citation checks, but does not yet run an automated offline RAG benchmark suite measuring `Recall@k` or LLM-as-a-judge faithfulness scores.
2. **Hybrid Search & Reranking:** Retrieval currently uses dense vector similarity only; adding BM25 lexical search (crucial for exact CVE/CWE IDs) and a cross-encoder reranker is a natural next step.
3. **Production Observability (OpenTelemetry / Tracing):** Logs and `AuditLog` / `StageRecord` timestamps exist, but distributed tracing (`trace_id` across React → Node → Python → Groq) and token/cost dashboards are not yet implemented.
4. **Horizontal Scaling & External Auth:** Single-node SQLite + local ChromaDB works well for local/single-instance setups, but multi-replica scaling (PostgreSQL + pgvector, Redis rate limiting, OIDC/SSO with RBAC) has not been implemented.
5. **Streaming Workflow Progress (SSE/WebSockets):** Chat supports streaming, whereas the 5-stage workflow currently returns once all stages finish rather than streaming stage-by-stage progress to the UI.

