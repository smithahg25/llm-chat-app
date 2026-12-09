from datetime import datetime, timezone
from fastapi import APIRouter, Depends

from app.config import Settings, get_settings

# An APIRouter groups related endpoints together so main.py stays clean and modular.
router = APIRouter(tags=["Health"])


@router.get("/health")
def health_check(settings: Settings = Depends(get_settings)) -> dict[str, str]:
    """Confirm the Python AI service is running and reachable."""
    return {
        "status": "ok",
        "service": settings.service_name,
        "environment": settings.environment,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

