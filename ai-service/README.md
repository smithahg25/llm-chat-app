# NexusAI – Python AI Service (Phase 2B: Groq Vulnerability Analysis)

This directory contains the Python **FastAPI** microservice for NexusAI's AI/LLM, RAG, and Security Copilot features.
The existing React frontend and Node.js backend remain intact; Node.js communicates with Python over HTTP using the shared `X-Service-Key` header.

---

## 1. Create and Activate a Virtual Environment

```bash
cd ai-service
python3 -m venv .venv
source .venv/bin/activate
```

*(On Windows PowerShell: `.venv\Scripts\Activate.ps1`)*

---

## 2. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## 3. Obtain a Groq API Key & Configure `.env`

1. Sign in at https://console.groq.com/ and create an API key under **API Keys**.
2. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
3. Set your values in `ai-service/.env`:
   - `SERVICE_API_KEY`: Generate a strong random secret (`openssl rand -hex 32`) and set the exact same value as `AI_SERVICE_API_KEY` in `backend/.env`.
   - `GROQ_API_KEY`: Paste your Groq API key (keep this **only** in `ai-service/.env`, never in frontend or git-tracked files).
   - `GROQ_MODEL`: Defaults to `openai/gpt-oss-20b` (configurable).
   - `GROQ_TIMEOUT_SECONDS`: Defaults to `30`.

---

## 4. Run the Python Service

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Verify health:
```bash
curl http://127.0.0.1:8000/health
```

---

## 5. Run Tests (`pytest`)

All unit tests mock Groq so they run offline without spending API credits:

```bash
pytest -v
```

---

## 6. Test the Vulnerability Analysis Endpoint

### Direct Python call (requires `X-Service-Key`)
```bash
curl -X POST http://127.0.0.1:8000/api/v1/analysis/vulnerability \
  -H "Content-Type: application/json" \
  -H "X-Service-Key: YOUR_SERVICE_API_KEY" \
  -d '{
    "title": "SQL Injection in Login Handler",
    "description": "User input from req.body.username is concatenated into a raw SQL query.",
    "severity": "CRITICAL",
    "cwe": "CWE-89",
    "affected_component": "src/controllers/authController.ts",
    "evidence": "const q = \"SELECT * FROM users WHERE username = '\''\" + req.body.username + \"'\''\";"
  }'
```

### Through Node.js (requires user JWT from `POST /auth/login`)
```bash
curl -X POST http://127.0.0.1:3001/api/analysis/vulnerability \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -d '{
    "title": "SQL Injection in Login Handler",
    "description": "User input from req.body.username is concatenated into a raw SQL query.",
    "severity": "CRITICAL",
    "cwe": "CWE-89"
  }'
```

### Example Structured Response
```json
{
  "vulnerability_type": "SQL Injection (CWE-89)",
  "summary": "Untrusted username input is concatenated directly into a raw SQL query.",
  "root_cause": "Missing parameterized query binding in authController.ts.",
  "potential_impact": "Attackers may bypass authentication or read unauthorized database records.",
  "exploitation_conditions": ["User-controlled input reaches the raw SQL string unescaped."],
  "remediation": ["Replace string concatenation with parameterized queries or Prisma ORM bindings."],
  "validation_steps": ["Add automated tests sending SQL metacharacters and verify safe handling."],
  "assumptions": ["Assumes db.raw executes the concatenated string directly."],
  "missing_information": ["Database driver version and any upstream input validation."],
  "confidence_level": "HIGH",
  "confidence_rationale": "The provided snippet explicitly shows raw string concatenation in a SQL query.",
  "evidence_used": ["const q = \"SELECT * FROM users WHERE username = '\" + req.body.username + \"'\";"]
}
```

---

## 7. Troubleshooting

- **`503 Service authentication is not configured`**: `SERVICE_API_KEY` is empty in `ai-service/.env`.
- **`503 GROQ_API_KEY is not configured`**: `GROQ_API_KEY` is missing in `ai-service/.env`.
- **`401` / `403` from Python**: `AI_SERVICE_API_KEY` in `backend/.env` does not match `SERVICE_API_KEY` in `ai-service/.env`.
- **`504` Timeout**: Increase `GROQ_TIMEOUT_SECONDS` in `ai-service/.env` or check network access to `api.groq.com`.
- **`429` Rate Limit**: Groq quota/rate limit reached; wait briefly and retry.

---

## 8. Phase 3A: Local Embeddings & RAG Foundation

### Key Concepts (Beginner-Friendly)
- **Embeddings:** Numbers (vectors) that represent the *meaning* of text. Similar security topics end up close together in vector space.
- **Chunking:** Splitting long security documents into smaller overlapping pieces (`RAG_CHUNK_SIZE=500`, `RAG_CHUNK_OVERLAP=80`) so search finds exact relevant sections without cutting sentences in half.
- **Vector Database (ChromaDB):** Stores those vectors on disk (`CHROMA_PERSIST_DIRECTORY=./data/chroma`) so you can run fast similarity searches without re-embedding documents on every restart.
- **Local Embeddings:** Uses Sentence Transformers (`BAAI/bge-small-en-v1.5`, 384 dimensions) on CPU by default—no document text is sent to external embedding APIs.

### RAG Configuration (`.env`)
- `EMBEDDING_MODEL_NAME=BAAI/bge-small-en-v1.5`
- `EMBEDDING_DEVICE=cpu` (set `auto` or `cuda` for GPU)
- `EMBEDDING_NORMALIZE=true`
- `CHROMA_PERSIST_DIRECTORY=./data/chroma`
- `CHROMA_COLLECTION_NAME=nexusai_security_docs`

### Testing Document Ingestion, Search & Deletion (via Node.js JWT)
```bash
# 1. Ingest a document
curl -X POST http://127.0.0.1:3001/api/v2/rag/documents \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -d '{"title":"OWASP SQLi","source":"OWASP","content":"Always use parameterized queries.","format":"markdown"}'

# 2. Search your documents
curl -X POST http://127.0.0.1:3001/api/v2/rag/search \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -d '{"query":"parameterized queries","top_k":3}'

# 3. Delete a document by ID
curl -X DELETE http://127.0.0.1:3001/api/v2/rag/documents/DOC_ID \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"
```

---

## 9. Phase 3B: RAG Question Answering with Groq

### How RAG Question Answering Works
1. **Retrieval:** Your question is embedded locally (`BAAI/bge-small-en-v1.5`) and matched against **only your** indexed chunks in ChromaDB (`owner_id` filter). Chunks below `RAG_SIMILARITY_THRESHOLD` (default `0.35`) are discarded.
2. **Generation:** Only the relevant retrieved chunks are sent to Groq inside `<untrusted_retrieved_documents>` tags. If no relevant chunks pass the threshold, the service returns `evidence_status: "INSUFFICIENT"` immediately without calling Groq.
3. **Source Attribution:** Groq returns `cited_chunk_ids`, and Python maps them back to the verified ChromaDB metadata (`document_id`, `document_title`, `source`, `chunk_id`, `excerpt`, `similarity_score`) so citations cannot be fabricated.

### Example Request (`POST /api/rag/chat` via Node.js)
```bash
curl -X POST http://127.0.0.1:3001/api/rag/chat \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -d '{"question": "How should we mitigate CVE-2024-37890 in Express?", "top_k": 5}'
```

### Example Response
```json
{
  "answer": "Upgrade Express to version 4.19.2 or higher as documented in the indexed advisory.",
  "sources": [
    {
      "document_id": "doc-1234567890abcdef",
      "document_title": "Express Security Advisory",
      "source": "GitHub Advisory",
      "chunk_id": "doc-1234567890abcdef::chunk::0",
      "excerpt": "Express versions prior to 4.19.2 are affected...",
      "similarity_score": 0.7842
    }
  ],
  "retrieved_chunks_count": 1,
  "evidence_status": "SUFFICIENT"
}
```

---

## 10. Phase 3C: Security Knowledge Ingestion & Document Intelligence

### Supported Formats
- **PDF** (`.pdf` via `pypdf`), **TXT** (`.txt`), **Markdown** (`.md`, `.markdown`), **JSON** (`.json`), and **SARIF 2.1.0** (`.sarif`).

### Phase 3C Endpoints (via Node.js JWT `/api/v2/rag/*`)
- `GET /api/v2/rag/documents` — List documents owned by the authenticated user.
- `POST /api/v2/rag/documents/upload` — Multipart file upload (`file`, `title`, `source`) with size limits (`5 MB`), path-traversal protection, and SHA-256 deduplication.
- `POST /api/v2/rag/documents/sarif` — Import a SARIF 2.1.0 scanner report (`ruleId`, tool, severity, CWE, file/line, remediation).
- `POST /api/v2/rag/sources/nvd/sync` — Sync CVE records from NIST NVD API v2.0 (optional `NVD_API_KEY` in `.env`).
- `POST /api/v2/rag/sources/github/sync` — Sync public GitHub Security Advisories (optional `GITHUB_TOKEN` in `.env`).

### Deduplication & Lifecycle
- Every document is tracked in `DOCUMENT_REGISTRY_PATH` (`./data/document_registry.json`) with `status` (`pending`, `indexed`, `failed`), `content_hash` (SHA-256), `owner_id`, and `SecurityMetadata`.
- Re-ingesting identical content for the same owner skips re-embedding (`duplicate_skipped: true`).
- Cross-user overwrites and deletions are blocked (`403 Forbidden`).

---

## 11. Phase 4A: Deterministic Vulnerability Risk Assessment Engine

### CVSS vs. EPSS vs. Internal Risk Score
- **CVSS (v3.1 / v4.0):** Measures *technical severity* from an official vector string using the `cvss` library (never computed by an LLM).
- **EPSS (FIRST API):** Measures *30-day exploitation probability* (`0.0–1.0`) for a CVE, cached with a configurable TTL (`EPSS_CACHE_TTL_SECONDS=3600`). **EPSS probability** drives the exploitation-likelihood score (`epss_probability * 100`), while **EPSS percentile** is returned separately as relative-ranking metadata. Missing EPSS records (`available: false`) are kept distinct from a `0.0` probability.
- **Internal Business Risk Score (`0–100`):** Combines Technical Severity (`0.40`), Exploit Likelihood (`0.25`), and Business Impact (`0.35`, averaged over Asset Criticality, Internet Exposure, Data Sensitivity, and Production Status).
  - **Compensating Controls:** Controls only reduce Business Impact when **both** applicable to the vulnerability/exposure (e.g., WAF for web/injection on non-internal assets, MFA for auth issues) **and** given an explicit `control_effectiveness` (`LOW`, `MEDIUM`, `HIGH`). Irrelevant controls or controls missing effectiveness are recorded in `score_breakdown.ignored_controls` with `0` reduction.
  - **Completeness (`COMPLETE` / `PROVISIONAL` / `INSUFFICIENT`):** Explicitly reports whether business context and EPSS were available, which dimensions are missing, and which neutral-baseline assumptions (`50.0`) were applied.
  - **Breakdown (`score_breakdown`):** Shows exact weights, raw sub-scores, weighted contributions, and applied/ignored controls.
  - Thresholds: `CRITICAL >= 80`, `HIGH >= 60`, `MEDIUM >= 40`, `LOW < 40`, and `UNKNOWN` when both CVSS and EPSS are missing.
  - Missing sub-dimensions use a conservative neutral baseline (`50.0`) rather than `0.0` and are listed in `missing_information`.

### Example Request (`POST /api/risk/assess` via Node.js JWT)
```bash
curl -X POST http://127.0.0.1:3001/api/risk/assess \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -d '{
    "title": "Critical Express RCE / Prototype Pollution",
    "description": "Publicly exposed API gateway running vulnerable dependency.",
    "cve_id": "CVE-2024-37890",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "business_context": {
      "asset_criticality": "CRITICAL",
      "internet_exposure": "PUBLIC",
      "data_sensitivity": "HIGH",
      "production_status": "PRODUCTION"
    },
    "include_llm_explanation": true
  }'
```
