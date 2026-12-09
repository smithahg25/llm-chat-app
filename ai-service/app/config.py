from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration loaded from environment variables or a .env file.

    Pydantic Settings automatically reads matching environment variables
    (case-insensitive) and validates their types at startup.
    """

    service_name: str = "nexusai-ai-service"
    environment: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000

    # Shared secret used by the Node.js backend in the X-Service-Key header.
    # Never hardcode a real secret here; set SERVICE_API_KEY in your .env file.
    service_api_key: str = ""

    # Groq LLM configuration (kept strictly inside the Python AI service)
    groq_api_key: str = ""
    groq_model: str = "openai/gpt-oss-20b"
    groq_timeout_seconds: float = 30.0

    # Local RAG Embeddings & ChromaDB Vector Storage
    embedding_model_name: str = "BAAI/bge-small-en-v1.5"
    embedding_device: str = "cpu"  # "cpu" by default; set "cuda" or "auto" if GPU is available
    embedding_normalize: bool = True
    chroma_persist_directory: str = "./data/chroma"
    chroma_collection_name: str = "nexusai_security_docs"
    rag_chunk_size: int = 500
    rag_chunk_overlap: int = 80
    rag_max_document_chars: int = 100000
    rag_similarity_threshold: float = 0.35
    rag_default_top_k: int = 5
    rag_max_top_k: int = 20
    rag_max_upload_bytes: int = 5 * 1024 * 1024
    document_registry_path: str = "./data/document_registry.json"
    workflow_db_path: str = "./data/workflows.db"

    # External Security Advisory Sources (optional keys for higher rate limits)
    nvd_api_key: str = ""
    nvd_api_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    github_token: str = ""
    github_advisory_api_url: str = "https://api.github.com/advisories"
    external_sync_timeout_seconds: float = 20.0

    # Phase 4A: Deterministic Risk Assessment, EPSS & Thresholds
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    epss_timeout_seconds: float = 10.0
    epss_cache_ttl_seconds: int = 3600
    risk_weight_technical: float = 0.40
    risk_weight_exploit_likelihood: float = 0.25
    risk_weight_business_impact: float = 0.35
    risk_threshold_critical: float = 80.0
    risk_threshold_high: float = 60.0
    risk_threshold_medium: float = 40.0
    risk_max_batch_size: int = 25

    # Comma-separated origins for local browser debugging (leave empty in production
    # since Node.js communicates with this service server-to-server).
    allowed_origins: str = ""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins(self) -> list[str]:
        """Parse comma-separated allowed_origins into a clean list of URLs."""
        if not self.allowed_origins.strip():
            return []
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance so .env is only read once."""
    return Settings()

