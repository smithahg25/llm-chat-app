from functools import lru_cache
import logging
from typing import Protocol

logger = logging.getLogger(__name__)


class EmbeddingServiceError(Exception):
    """Raised when local embedding model loading or inference fails."""

    def __init__(self, message: str = "Local embedding service failed.") -> None:
        super().__init__(message)
        self.message = message


class EmbeddingProvider(Protocol):
    """Protocol allowing unit tests to inject a lightweight mock embedding provider."""

    model_name: str
    dimension: int

    def embed_texts(self, texts: list[str]) -> list[list[float]]: ...

    def embed_query(self, query: str) -> list[float]: ...


def _resolve_device(requested_device: str) -> str:
    device = (requested_device or "cpu").strip().lower()
    if device == "auto":
        try:
            import torch

            return "cuda" if torch.cuda.is_available() else "cpu"
        except Exception:
            return "cpu"
    return device


@lru_cache(maxsize=2)
def _load_sentence_transformer(model_name: str, device: str):
    """Load and cache the SentenceTransformer model once per (model_name, device)."""
    try:
        from sentence_transformers import SentenceTransformer

        logger.info("Loading local embedding model '%s' on device '%s'.", model_name, device)
        return SentenceTransformer(model_name, device=device)
    except Exception as exc:
        logger.error("Failed to load local embedding model '%s': %s", model_name, type(exc).__name__)
        raise EmbeddingServiceError(
            f"Unable to load local embedding model '{model_name}'."
        ) from exc


class LocalEmbeddingService:
    """Generates local dense embeddings using Sentence Transformers (CPU by default)."""

    def __init__(
        self,
        model_name: str = "BAAI/bge-small-en-v1.5",
        device: str = "cpu",
        normalize: bool = True,
    ) -> None:
        self.model_name = model_name
        self.device = _resolve_device(device)
        self.normalize = normalize
        self._model = None

    def _get_model(self):
        if self._model is None:
            self._model = _load_sentence_transformer(self.model_name, self.device)
        return self._model

    @property
    def dimension(self) -> int:
        model = self._get_model()
        dim = model.get_sentence_embedding_dimension()
        return int(dim) if dim is not None else 0

    def embed_texts(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        try:
            model = self._get_model()
            vectors = model.encode(
                texts,
                normalize_embeddings=self.normalize,
                convert_to_numpy=True,
                show_progress_bar=False,
            )
            return [vec.tolist() for vec in vectors]
        except EmbeddingServiceError:
            raise
        except Exception as exc:
            logger.error("Embedding generation failed: %s", type(exc).__name__)
            raise EmbeddingServiceError("Failed to generate local embeddings.") from exc

    def embed_query(self, query: str) -> list[float]:
        vectors = self.embed_texts([query])
        return vectors[0]

