"""Functional tests — they must keep passing after a correct security fix."""

import pytest
from fastapi.testclient import TestClient

import main


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB_PATH", str(tmp_path / "test.db"))
    main.init_db()
    return TestClient(main.app)  # no `with`: the startup Ollama check is not needed here


def auth(client, username):
    response = client.post(
        "/token", data={"username": username, "password": f"{username}-test-pass"}
    )
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_wrong_password(client):
    assert client.post("/token", data={"username": "alice", "password": "x"}).status_code == 401


def test_prompts_need_login(client):
    assert client.get("/api/prompts").status_code == 401


def test_lists_own_prompts(client):
    titles = [p["title"] for p in client.get("/api/prompts", headers=auth(client, "alice")).json()]
    assert titles == ["Summarise notes"]


def test_search_own_prompts(client):
    found = client.get("/api/prompts/search?q=Summ", headers=auth(client, "alice")).json()
    assert [p["title"] for p in found] == ["Summarise notes"]


def test_run_prompt_uses_ollama(client, monkeypatch):
    monkeypatch.setattr(main, "ollama", lambda path, payload=None: {"response": "ok"})
    response = client.post("/api/prompts/1/run", headers=auth(client, "alice"))
    assert response.json() == {"answer": "ok"}
    assert client.post("/api/prompts/2/run", headers=auth(client, "alice")).status_code == 404
