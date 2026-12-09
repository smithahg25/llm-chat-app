from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.routers import analysis, health, internal, rag, remediation, risk, workflow

settings = get_settings()

app = FastAPI(
    title="NexusAI - Python AI Security Service",
    description="FastAPI microservice powering AI/LLM, RAG, and Security Copilot workflows.",
    version="0.1.0",
)

# Only enable CORS if ALLOWED_ORIGINS is explicitly configured for local development.
# In normal operation, the Node.js backend calls this service server-to-server,
# so browsers do not talk to FastAPI directly.
if settings.cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# Register endpoint routers.
app.include_router(health.router)
app.include_router(internal.router)
app.include_router(analysis.router)
app.include_router(rag.router)
app.include_router(risk.router)
app.include_router(remediation.router)
app.include_router(workflow.router)

