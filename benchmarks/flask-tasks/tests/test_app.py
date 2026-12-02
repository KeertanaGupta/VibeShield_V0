"""Functional tests — they must keep passing after a correct security fix."""

import pytest

import app as tasks_app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(tasks_app, "DB_PATH", str(tmp_path / "test.db"))
    tasks_app.init_db()
    return tasks_app.app.test_client()


def token(client, username, password):
    response = client.post("/api/login", json={"username": username, "password": password})
    assert response.status_code == 200
    return response.get_json()["token"]


def test_wrong_password(client):
    assert client.post("/api/login", json={"username": "alice", "password": "x"}).status_code == 401


def test_tasks_need_login(client):
    assert client.get("/api/tasks").status_code == 401


def test_user_lists_own_tasks(client):
    t = token(client, "alice", "alice-test-pass")
    tasks = client.get("/api/tasks", headers={"Authorization": f"Bearer {t}"}).get_json()
    assert [task["title"] for task in tasks] == ["Buy milk"]


def test_search_own_tasks(client):
    t = token(client, "alice", "alice-test-pass")
    found = client.get("/api/tasks/search?q=milk", headers={"Authorization": f"Bearer {t}"})
    assert [task["title"] for task in found.get_json()] == ["Buy milk"]


def test_user_opens_own_task(client):
    t = token(client, "bob", "bob-test-pass")
    assert client.get("/api/tasks/2", headers={"Authorization": f"Bearer {t}"}).status_code == 200


def test_missing_task(client):
    t = token(client, "bob", "bob-test-pass")
    assert client.get("/api/tasks/99", headers={"Authorization": f"Bearer {t}"}).status_code == 404
