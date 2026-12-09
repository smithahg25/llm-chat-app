from datetime import datetime, timezone
from fastapi import APIRouter, Depends

from app.config import Settings, get_settings
from app.security import verify_service_key

# Every route on this router requires a valid X-Service-Key header.
router = APIRouter(
    prefix="/api/v1/internal",
    tags=["Internal"],
    dependencies=[Depends(verify_service_key)],
)


@router.get("/status")
def internal_status(settings: Settings = Depends(get_settings)) -> dict[str, object]:
    """Protected diagnostic endpoint used by Node.js to verify authenticated connectivity."""
    return {
        "status": "ok",
        "authenticated": True,
        "service": settings.service_name,
        "environment": settings.environment,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

