import sys
from pathlib import Path

# Ensure ai-service/ is on Python's import path when running `pytest` directly
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import app
from app.security import verify_service_key

client = TestClient(app)


def test_health_endpoint():
    """GET /health should return 200 OK with service status metadata."""
    response = client.get("/health")
    assert response.status_code == 200

    data = response.json()
    assert data["status"] == "ok"
    assert data["service"] == "nexusai-ai-service"
    assert "environment" in data
    assert "timestamp" in data


def test_verify_service_key_rejects_unconfigured():
    """Fail closed (503) if SERVICE_API_KEY is empty on the server."""
    settings = Settings(service_api_key="")
    with pytest.raises(HTTPException) as exc_info:
        verify_service_key(provided_key="anything", settings=settings)
    assert exc_info.value.status_code == 503


def test_verify_service_key_rejects_missing_and_invalid():
    """Reject missing (401) or wrong (403) X-Service-Key headers."""
    settings = Settings(service_api_key="test-key-from-env")

    with pytest.raises(HTTPException) as missing_exc:
        verify_service_key(provided_key=None, settings=settings)
    assert missing_exc.value.status_code == 401

    with pytest.raises(HTTPException) as invalid_exc:
        verify_service_key(provided_key="wrong-key", settings=settings)
    assert invalid_exc.value.status_code == 403


def test_verify_service_key_accepts_valid():
    """Accept a matching X-Service-Key header."""
    settings = Settings(service_api_key="test-key-from-env")
    result = verify_service_key(provided_key="test-key-from-env", settings=settings)
    assert result == "test-key-from-env"

