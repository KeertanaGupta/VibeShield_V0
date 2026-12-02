"""Session authentication (Feature 2)."""

import pytest
from rest_framework.test import APIClient

from projects.models import User

pytestmark = pytest.mark.django_db


@pytest.fixture
def browser():
    """A client that enforces CSRF like a real browser session."""
    client = APIClient(enforce_csrf_checks=True)
    token = client.get("/api/auth/csrf/").json()["csrfToken"]
    client.credentials(HTTP_X_CSRFTOKEN=token)
    return client


SIGNUP = {
    "username": "keertana2",
    "email": "k@example.test",
    "password": "a-long-test-passphrase-42",
    "github_username": "keertana-test",
}


def test_csrf_endpoint_sets_cookie():
    client = APIClient()
    response = client.get("/api/auth/csrf/")
    assert response.status_code == 200
    assert "csrftoken" in response.cookies


def test_signup_requires_csrf_token():
    client = APIClient(enforce_csrf_checks=True)
    assert client.post("/api/auth/signup/", SIGNUP, format="json").status_code == 403


def test_signup_logs_in_and_me_works(browser):
    response = browser.post("/api/auth/signup/", SIGNUP, format="json")
    assert response.status_code == 201, response.content
    assert "password" not in response.json()
    me = browser.get("/api/auth/me/").json()
    assert me["username"] == "keertana2" and me["github_username"] == "keertana-test"
    assert User.objects.get(username="keertana2").check_password(SIGNUP["password"])


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("password", "password"),
        ("password", "12345678"),
        ("username", "x"),
        ("github_username", "-bad-"),
    ],
)
def test_signup_validation(browser, field, value):
    assert (
        browser.post("/api/auth/signup/", {**SIGNUP, field: value}, format="json").status_code
        == 400
    )


def test_duplicate_username_is_rejected(browser, user):
    payload = {**SIGNUP, "username": "KEERTANA"}
    assert browser.post("/api/auth/signup/", payload, format="json").status_code == 400


def test_login_logout_cycle(browser, user):
    bad = browser.post(
        "/api/auth/login/", {"username": "keertana", "password": "nope"}, format="json"
    )
    assert bad.status_code == 400
    assert browser.get("/api/auth/me/").status_code == 403
    good = browser.post(
        "/api/auth/login/",
        {"username": "keertana", "password": "test-only-password-123"},
        format="json",
    )
    assert good.status_code == 200
    browser.credentials(HTTP_X_CSRFTOKEN=browser.cookies["csrftoken"].value)
    assert browser.get("/api/auth/me/").status_code == 200
    assert browser.post("/api/auth/logout/").status_code == 204
    assert browser.get("/api/auth/me/").status_code == 403


def test_profile_update(user):
    client = APIClient()
    client.force_authenticate(user)
    response = client.patch("/api/auth/me/", {"github_username": "new-name"}, format="json")
    assert response.json()["github_username"] == "new-name"
    assert (
        client.patch("/api/auth/me/", {"github_username": "bad name!"}, format="json").status_code
        == 400
    )


def test_login_ignores_username_case(browser, user):
    response = browser.post(
        "/api/auth/login/",
        {"username": "Keertana", "password": "test-only-password-123"},
        format="json",
    )
    assert response.status_code == 200 and response.json()["username"] == "keertana"
