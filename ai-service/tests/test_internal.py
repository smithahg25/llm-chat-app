import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.main import app

client = TestClient(app)


def test_internal_status_requires_configured_key():
    """Return 503 if SERVICE_API_KEY is not configured on the server."""
    app.dependency_overrides[get_settings] = lambda: Settings(service_api_key="")
    try:
        response = client.get("/api/v1/internal/status", headers={"X-Service-Key": "any-key"})
        assert response.status_code == 503
    finally:
        app.dependency_overrides.clear()


def test_internal_status_rejects_missing_key():
    """Return 401 when X-Service-Key header is omitted."""
    app.dependency_overrides[get_settings] = lambda: Settings(service_api_key="test-secret-key")
    try:
        response = client.get("/api/v1/internal/status")
        assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_internal_status_rejects_invalid_key():
    """Return 403 when X-Service-Key header does not match."""
    app.dependency_overrides[get_settings] = lambda: Settings(service_api_key="test-secret-key")
    try:
        response = client.get("/api/v1/internal/status", headers={"X-Service-Key": "wrong-key"})
        assert response.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_internal_status_accepts_valid_key():
    """Return 200 with authenticated status when X-Service-Key matches."""
    app.dependency_overrides[get_settings] = lambda: Settings(service_api_key="test-secret-key")
    try:
        response = client.get("/api/v1/internal/status", headers={"X-Service-Key": "test-secret-key"})
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["authenticated"] is True
        assert data["service"] == "nexusai-ai-service"
    finally:
        app.dependency_overrides.clear()

