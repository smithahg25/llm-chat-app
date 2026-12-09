from fastapi import APIRouter, Depends, HTTPException, status

from app.config import Settings, get_settings
from app.routers.rag import get_embedding_service, get_groq_client, get_vector_store
from app.schemas.remediation import RemediationRequest, RemediationResponse
from app.security import verify_service_key
from app.services.embedding_service import EmbeddingProvider, EmbeddingServiceError
from app.services.groq_client import GroqClient, GroqServiceError
from app.services.rag_chat import VectorStoreOperationError
from app.services.remediation_service import RemediationService
from app.services.vector_store import ChromaVectorStore

router = APIRouter(
    prefix="/api/v1/remediation",
    tags=["Remediation"],
    dependencies=[Depends(verify_service_key)],
)


def get_remediation_service(
    settings: Settings = Depends(get_settings),
    embedder: EmbeddingProvider = Depends(get_embedding_service),
    store: ChromaVectorStore = Depends(get_vector_store),
    groq_client: GroqClient = Depends(get_groq_client),
) -> RemediationService:
    return RemediationService(
        embedder=embedder,
        store=store,
        groq_client=groq_client,
        similarity_threshold=settings.rag_similarity_threshold,
    )


@router.post("/generate", response_model=RemediationResponse)
async def generate_remediation(
    payload: RemediationRequest,
    service: RemediationService = Depends(get_remediation_service),
) -> RemediationResponse:
    """Generate evidence-backed vulnerability remediation recommendations."""
    try:
        return await service.generate_remediation(payload)
    except EmbeddingServiceError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=exc.message) from exc
    except VectorStoreOperationError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=exc.message) from exc
    except GroqServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

