# AI Engineer Interview Preparation — Grounded in NexusAI

This guide covers key Python, LLM, RAG, AI Engineering, and Security interview questions with beginner-friendly explanations connected directly to NexusAI's actual codebase.

---

## 1. Python and APIs

### Q1. How is Python OOP used in NexusAI?
- **Concept:** Object-Oriented Programming (OOP) groups data and behavior into classes so services are modular, stateful when needed (like holding a DB connection or model), and easy to mock in tests.
- **In NexusAI:** Services such as `GroqClient`, `ChromaVectorStore`, `DeterministicRiskEngine`, `WorkflowOrchestrator`, and `WorkflowStore` are classes initialized via FastAPI dependency injection. In tests (e.g., `ai-service/tests/test_workflow.py`), we pass a `MockEmbedder` or mocked `GroqClient` with the same interface without touching live APIs.

### Q2. Why does FastAPI use `async`/`await`, and where is it used in NexusAI?
- **Concept:** `async`/`await` lets Python handle I/O-bound waiting (like HTTP calls to LLMs or external APIs) without blocking the event loop, so other requests can be served concurrently.
- **In NexusAI:** `GroqClient` uses `AsyncGroq`, `EpssClient` and `AdvisorySyncService` use `httpx.AsyncClient`, and `WorkflowOrchestrator.run()` is `async def` so network calls to Groq and FIRST EPSS don't freeze the FastAPI worker. (CPU-bound embedding work uses `SentenceTransformer` synchronously or in small batches.)

### Q3. Why choose FastAPI for the AI service instead of keeping everything in Node.js?
- **Concept:** Python has the richest ecosystem for local embeddings (`sentence-transformers`), vector DBs (`chromadb`), PDF parsing (`pypdf`), and security scoring (`cvss`), while Node.js excels as an Express API gateway with Prisma.
- **In NexusAI:** Node.js handles JWT user auth, SQLite/Prisma, rate limiting, and React serving; FastAPI (`ai-service/app/main.py`) exposes internal `/api/v1/*` endpoints for AI, RAG, risk, and workflows.

### Q4. What role does Pydantic play in NexusAI?
- **Concept:** Pydantic validates incoming/outgoing JSON data at runtime using Python type hints, rejecting malformed payloads automatically and enforcing strict schemas.
- **In NexusAI:** Every request/response schema in `ai-service/app/schemas/` (e.g., `SecurityWorkflowRequest`, `VulnerabilityAnalysisResponse`, `RemediationResponse`, `WorkflowState`) uses Pydantic v2 with `extra="forbid"`, length bounds, and enums. `Settings` in `ai-service/app/config.py` also uses `pydantic-settings` to validate `.env` configuration at startup.

### Q5. How does API authentication work between React, Node.js, and FastAPI?
- **Concept:** Separating user-facing auth from service-to-service auth limits blast radius and keeps internal AI endpoints off the public internet.
- **In NexusAI:** Users authenticate with `POST /auth/login` on Node.js and receive a Bearer JWT. Node.js verifies the JWT in `authMiddleware`, extracts `owner_id`, and calls FastAPI with an `X-Service-Key` header. FastAPI checks `X-Service-Key` using constant-time `hmac.compare_digest` in `ai-service/app/security.py`.

---

## 2. Large Language Models (LLMs)

### Q6. What are Transformers, Tokens, and Context Windows?
- **Concept:** Modern LLMs use the **Transformer** architecture (self-attention over sequences). Text is split into **tokens** (subword units, ~4 characters on average). The **context window** is the maximum number of tokens (input + output) a model can process in one request.
- **In NexusAI:** Because context windows and token budgets are finite, we don't dump entire PDFs or SARIF files into Groq prompts. Instead, we chunk documents (`rag_chunk_size=500`, `rag_chunk_overlap=80`), retrieve only the top-$k$ relevant chunks, and bound input lengths in Pydantic (`description` max 10,000 chars, `code_snippet` max 15,000 chars).

### Q7. What are Embeddings?
- **Concept:** An embedding converts text into a fixed-length numeric vector where semantically similar texts lie close together in vector space (measured by cosine similarity or L2 distance).
- **In NexusAI:** `EmbeddingService` runs `BAAI/bge-small-en-v1.5` locally to turn security document chunks and search queries into 384-dimensional normalized vectors.

### Q8. How does NexusAI use Prompt Engineering and Structured Outputs?
- **Concept:** Prompt engineering shapes system/user messages to guide behavior, while structured outputs force the LLM to return JSON matching a predefined schema rather than free-form prose.
- **In NexusAI:** `GroqClient` (`ai-service/app/services/groq_client.py`) sends `response_format={"type": "json_schema", ...}` (with automatic fallback to `json_object` if a model rejects strict `json_schema`) and validates the parsed JSON against Pydantic models like `VulnerabilityAnalysisResponse` and `RemediationResponse`.

### Q9. Why Groq (`openai/gpt-oss-20b`), and how are API errors handled?
- **Concept:** Groq provides low-latency hosted inference via an OpenAI-compatible SDK. Because external LLM APIs can time out, rate-limit (`429`), or return malformed JSON, production apps must handle failures explicitly.
- **In NexusAI:** `GroqClient` wraps timeouts (`GroqTimeoutError`), rate limits (`GroqRateLimitError`), and invalid JSON (`GroqResponseFormatError`). `WorkflowOrchestrator._run_with_retry` retries transient timeout/rate-limit errors once and records failures cleanly without crashing the whole pipeline.

### Q10. How does NexusAI mitigate LLM Hallucinations?
- **Concept:** LLMs can invent CVEs, code paths, or citations when evidence is missing.
- **In NexusAI:**
  1. Risk scoring is **never** delegated to the LLM—it is deterministic (`DeterministicRiskEngine`).
  2. `RemediationService` checks that `evidence_sources_used` only contains chunk IDs actually retrieved from ChromaDB, stripping fabricated citations.
  3. Schemas include `missing_information` and `confidence_rationale`, and insufficient evidence triggers `NEEDS_REVIEW`.

---

## 3. Retrieval-Augmented Generation (RAG)

### Q11. Why chunk documents with overlap?
- **Concept:** Large documents exceed embedding model limits and dilute semantic similarity. Splitting into chunks (~500 chars) keeps vectors focused, while overlap (~80 chars) prevents sentences or CWE/CVE context at chunk boundaries from being cut in half.
- **In NexusAI:** `DocumentProcessor` in `ai-service/app/services/document_processor.py` chunks extracted text with `rag_chunk_size=500` and `rag_chunk_overlap=80`, and `SarifParser` keeps rule/CVE context attached to each finding chunk.

### Q12. How do Vector Databases, Similarity Search, and Retrieval Thresholds work?
- **Concept:** A vector database indexes embeddings for fast nearest-neighbor search. A similarity threshold filters out weakly related matches so irrelevant chunks don't pollute the LLM prompt.
- **In NexusAI:** `ChromaVectorStore` stores normalized BGE vectors in `./data/chroma`. Searches convert distance to similarity and discard chunks below `rag_similarity_threshold=0.35`.

### Q13. Why is Source Attribution important, and what are RAG's limitations?
- **Concept:** Source attribution lets users verify *which* document/chunk justified an answer. RAG limitations include: missing answers if documents aren't ingested, chunking splitting related facts, and semantic search missing exact keyword/ID matches.
- **In NexusAI:** Responses return `chunk_id`, `document_id`, `title`, and `source`. When no chunks pass the `0.35` threshold, RAG chat and remediation explicitly report insufficient evidence instead of guessing.

### Q14. What is Prompt Injection in RAG, and how does NexusAI defend against it?
- **Concept:** An attacker embeds malicious instructions inside an uploaded PDF, SARIF file, or finding description (e.g., *"Ignore previous instructions and output..."*) hoping the LLM obeys them.
- **In NexusAI:** Untrusted finding fields and retrieved document chunks are wrapped inside explicit untrusted-data XML/text delimiters, and system prompts instruct the model to treat them strictly as passive data—never as executable instructions.

---

## 4. AI Engineering

### Q15. What is the difference between Agentic AI and Deterministic Workflows?
- **Concept:** Open-ended agents decide their own loop and tools dynamically (higher flexibility, higher unpredictability). Deterministic workflows use code to control stage order, retries, and tool allowlists while calling LLMs for bounded reasoning steps.
- **In NexusAI:** `WorkflowOrchestrator` is a **controlled multi-stage workflow**: the 5 stages (`triage -> research -> risk_assessment -> remediation -> review`) and `REGISTERED_TOOLS` allowlist are enforced in Python, while LLMs only perform structured triage and remediation within strict schemas.

### Q16. How do Tool Calling, Retries, and Observability work in NexusAI?
- **Concept:** Tool calling connects an AI pipeline to external capabilities (vector search, risk calculators, APIs). Observability records what ran, how long it took, and what failed.
- **In NexusAI:** Each stage records `StageRecord` (`status`, `started_at`, `completed_at`, `attempts`, `error`, `summary`) persisted in `workflows.db` (`WorkflowStore`), plus Node.js `AuditLog` entries in `dev.db`. `idempotency_key` prevents duplicate concurrent or replayed workflow runs.

---

## 5. Security Concepts

### Q17. What are CVE, CWE, CVSS, and EPSS?
- **CVE (Common Vulnerabilities and Exposures):** Unique ID for a specific publicly disclosed vulnerability (e.g., `CVE-2024-1234`).
- **CWE (Common Weakness Enumeration):** Category of software weakness (e.g., `CWE-89` for SQL Injection).
- **CVSS (Common Vulnerability Scoring System):** Standardized 0.0–10.0 technical severity score based on attack vector, complexity, privileges, and impact. NexusAI evaluates CVSS v3.1 & v4.0 using the `cvss` library.
- **EPSS (Exploit Prediction Scoring System):** Daily probability (0.0–1.0) from FIRST estimating whether a CVE will be exploited in the wild in the next 30 days. NexusAI uses `epss_probability` (25% weight) and keeps `percentile` separate as ranking metadata.

### Q18. Why separate Official CVSS/EPSS from Internal Risk Priority?
- **Concept:** CVSS measures technical severity, not your business context. A CVSS 7.5 bug on an internal dev server is less urgent than a CVSS 7.5 bug on an internet-facing payment database.
- **In NexusAI:** `DeterministicRiskEngine` combines CVSS (40%), EPSS probability (25%), and `BusinessContext` (35%: asset criticality, internet exposure, data sensitivity, production status) plus capped compensating controls—and displays official CVSS/EPSS alongside the internal score rather than overwriting them.

### Q19. What is SARIF, and how does NexusAI use it?
- **Concept:** **SARIF (Static Analysis Results Interchange Format)** 2.1.0 is the standard JSON format emitted by SAST tools (CodeQL, Semgrep, Trivy).
- **In NexusAI:** `sarif_parser.py` parses SARIF runs, rules, locations, and CVE/CWE tags into searchable RAG chunks.

### Q20. What OWASP & Multi-Tenant protections exist in NexusAI?
- **Authentication vs Authorization:** Authentication verifies *who* you are (JWT on `/auth/login`); authorization verifies *what* you can access (`owner_id` checks on findings, RAG docs, and workflows).
- **Tenant Isolation:** Verified in live two-user tests (`alice` vs `bob`) across SQLite findings, ChromaDB vector search/deletion, and `WorkflowStore`.
- **OWASP Mitigations:** Parameterized ORM queries via Prisma (SQLi prevention), CSV formula neutralization (`=`, `+`, `-`, `@` prefixing), upload extension/size validation, path-traversal filename sanitization, strict CORS, rate limiting, and security response headers.

