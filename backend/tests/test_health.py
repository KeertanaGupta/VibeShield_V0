import pytest
from rest_framework.test import APIClient

from vibeshield import health


@pytest.mark.django_db
def test_health_reports_database_and_redis_ok():
    response = APIClient().get("/api/health/")
    assert response.status_code == 200
    assert response.json() == {"database": "ok", "redis": "ok"}


@pytest.mark.django_db
def test_health_returns_503_when_redis_is_down(monkeypatch):
    monkeypatch.setattr(health, "check_redis", lambda: "error")
    response = APIClient().get("/api/health/")
    assert response.status_code == 503
    assert response.json()["redis"] == "error"
