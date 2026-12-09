import hmac
from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader

from app.config import Settings, get_settings

# FastAPI helper that looks for the "X-Service-Key" HTTP header on incoming requests.
# Setting auto_error=False lets us return our own clear error messages.
api_key_header = APIKeyHeader(name="X-Service-Key", auto_error=False)


def verify_service_key(
    provided_key: str | None = Depends(api_key_header),
    settings: Settings = Depends(get_settings),
) -> str:
    """Dependency for protected AI routes.

    Future routers (e.g., /rag, /triage, /cve) will add `dependencies=[Depends(verify_service_key)]`
    so only the Node.js backend—which knows SERVICE_API_KEY—can call them.
    """
    expected_key = settings.service_api_key

    # Fail closed if the server itself was started without a configured key.
    if not expected_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Service authentication is not configured (SERVICE_API_KEY missing).",
        )

    if not provided_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Service-Key header.",
        )

    # Use hmac.compare_digest to prevent timing attacks when comparing secrets.
    if not hmac.compare_digest(provided_key, expected_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid X-Service-Key header.",
        )

    return provided_key

