# NexusAI Production Deployment Guide

This guide covers deploying NexusAI (React + Vite frontend, Node.js + Express backend, and Python FastAPI AI service) in a hardened production environment.

## 1. Architecture & Network Boundaries

- **Publicly exposed**:
  - `frontend` (port `80` / TLS reverse proxy)
  - `backend` (port `3001`, proxied behind TLS/reverse proxy)
- **Internal-only (never expose publicly)**:
  - `ai-service` (port `8000`, reachable only on the internal Docker network by `backend` using `X-Service-Key`).

## 2. Required Production Environment Variables

### `backend/.env`
- `NODE_ENV=production`
- `PORT=3001`
- `JWT_SECRET=<strong-random-64-hex>` (application fails closed at startup in production if missing or left as default)
- `ADMIN_PASSWORD=<strong-unique-password>` (fails closed at startup in production if missing or left as `admin123`)
- `AUTH_USERS=<optional-json-array-of-{username,password}>` (for multi-user deployments)
- `CORS_ORIGIN=https://your-nexusai-domain.example` (strict comma-separated allowlist)
- `AI_SERVICE_URL=http://ai-service:8000`
- `AI_SERVICE_API_KEY=<same-strong-secret-as-SERVICE_API_KEY>`
- `DATABASE_URL=file:/app/prisma/dev.db`

### `ai-service/.env`
- `ENVIRONMENT=production`
- `SERVICE_API_KEY=<same-strong-secret-as-AI_SERVICE_API_KEY>` (generate with `openssl rand -hex 32`)
- `GROQ_API_KEY=<your-groq-api-key>` (never place in `backend/.env` or `frontend/.env`)
- `GROQ_MODEL=openai/gpt-oss-20b`
- `CHROMA_PERSIST_DIRECTORY=/app/data/chroma`
- `DOCUMENT_REGISTRY_PATH=/app/data/document_registry.json`
- `WORKFLOW_DB_PATH=/app/data/workflows.db`
- `ALLOWED_ORIGINS=` (leave empty in production; only `backend` calls `ai-service`)

## 3. Build & Start with Docker Compose

```bash
# 1. Verify required .env files exist and contain non-default secrets
test -f backend/.env && test -f ai-service/.env

# 2. Build and start all services
docker compose up -d --build

# 3. Verify service health
docker compose ps
```

## 4. Persistent Data, Backup & Recovery

Critical stateful data lives in:
1. `./backend/prisma/dev.db` — SQLite database for users, findings, findings ownership, and audit logs.
2. `./ai-service/data/chroma/` — ChromaDB vector embeddings for RAG documents.
3. `./ai-service/data/document_registry.json` — Document metadata & ownership registry.
4. `./ai-service/data/workflows.db` — SQLite WAL database for persisted 5-stage workflow executions and idempotency keys.

### Backup procedure
```bash
mkdir -p backups/$(date +%F)
sqlite3 backend/prisma/dev.db ".backup 'backups/$(date +%F)/dev.db'"
sqlite3 ai-service/data/workflows.db ".backup 'backups/$(date +%F)/workflows.db'"
tar -czf backups/$(date +%F)/ai-data.tar.gz ai-service/data/chroma ai-service/data/document_registry.json
```

### Recovery & Rollback
1. Stop services: `docker compose down`
2. Restore the backed-up `dev.db`, `workflows.db`, and `ai-service/data/` archive.
3. Check out the previous known-good Git commit / Docker image tag and run `docker compose up -d --build`.

## 5. Security Hardening Checklist
- Rotate `JWT_SECRET`, `SERVICE_API_KEY`, `AI_SERVICE_API_KEY`, and `ADMIN_PASSWORD` before go-live.
- Terminate TLS (HTTPS) at a reverse proxy (Nginx, Caddy, or cloud load balancer) in front of `frontend` and `backend`.
- Never mount `.env` files into frontend build images.
- Monitor `backend` logs and `ai-service` `/health` endpoint; rate limiting is enforced on `/auth/login` (20 req/15m) and `/api/*` (200 req/min).

