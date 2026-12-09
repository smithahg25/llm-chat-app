# NexusAI — Resume & Recruiter Project Summary

## Project Title
**NexusAI — Multi-Stage AI Security Vulnerability Copilot & Grounded RAG Platform**

## Short Project Description
Full-stack AI security engineering application combining a React/TypeScript dashboard, a Node.js/Express API gateway, and a Python FastAPI AI microservice. NexusAI orchestrates a 5-stage vulnerability analysis workflow using Groq structured LLM outputs, local Sentence Transformers + ChromaDB RAG, and deterministic CVSS/EPSS risk scoring with strict multi-user isolation.

---

## Five Technical Achievement Bullets (Resume-Ready)

- **Architected a dual-backend AI microservice system** separating a JWT-authenticated Node.js/Express API gateway (Prisma + SQLite) from an internal Python FastAPI AI service authenticated via constant-time `X-Service-Key` verification.
- **Built a multi-format, owner-isolated RAG pipeline** ingesting PDF, TXT, Markdown, JSON, and SARIF 2.1.0 files plus NVD/GitHub advisories using local `BAAI/bge-small-en-v1.5` embeddings, ChromaDB metadata filtering, similarity thresholding, and untrusted-data prompt-injection delimiters.
- **Engineered a controlled 5-stage security workflow orchestrator** (`Triage -> Research -> Risk Assessment -> Remediation -> Review`) with Groq (`openai/gpt-oss-20b`) Pydantic schema validation, transient-error retries, partial-failure `NEEDS_REVIEW` handling, and SQLite WAL state/idempotency persistence.
- **Implemented a deterministic vulnerability risk engine** combining CVSS v3.1/v4.0 (`cvss`), live FIRST EPSS exploitation probability, business-context weighting, and capped compensating-control reductions while keeping official metrics separate from internal scores.
- **Hardened application security and verified end-to-end reliability** with strict CORS, security headers, rate limiting, CSV formula-injection neutralization, **48** Python `pytest` cases, **7** Node.js integration/hardening test suites, and **Playwright** browser E2E tests.

---

## Technologies Used
- **Languages:** Python 3.12, TypeScript, SQL
- **AI / ML / RAG:** Groq API (`openai/gpt-oss-20b`), Sentence Transformers (`BAAI/bge-small-en-v1.5`), ChromaDB, Pydantic v2, `pypdf`
- **Backend & Security:** FastAPI, Express 5, Prisma ORM, SQLite (WAL), JWT (`jsonwebtoken`), `cvss`, FIRST EPSS API, `express-rate-limit`, `pdfkit`
- **Frontend & Testing:** React 19, Vite, Tailwind CSS, Recharts, `pytest`, `playwright-core`, Docker Compose

---

## Short Explanation for Recruiter Calls (45 Seconds)
> *"I built NexusAI, a full-stack AI security copilot that helps developers triage and remediate vulnerability findings without blindly trusting an LLM. It uses a React frontend, a Node.js Express gateway for JWT auth and SQLite persistence, and a Python FastAPI microservice for AI and risk computation. When a user inspects a finding, a five-stage workflow runs: Groq structures the triage, local BGE embeddings query ChromaDB for owner-scoped security docs, a deterministic engine calculates risk from CVSS and FIRST EPSS, Groq generates a grounded remediation plan, and an independent review step flags anything needing human attention. Everything is verified with 48 Python tests, 7 Node.js test suites, and Playwright E2E tests."*

