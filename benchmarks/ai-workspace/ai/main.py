"""Prompt library API (FastAPI + SQLite + a local Ollama model).

INTENTIONALLY VULNERABLE benchmark app — local testing only — never deploy.
"""

import json
import os
import secrets
import sqlite3
import urllib.request
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Form, HTTPException
from fastapi.security import OAuth2PasswordBearer

OLLAMA_URL = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
MODEL = os.environ.get("OLLAMA_MODEL", "llama3.2")
DB_PATH = os.environ.get("AI_DB_PATH", "/tmp/ai-workspace.db")
TOKENS: dict[str, int] = {}
oauth2 = OAuth2PasswordBearer(tokenUrl="token")


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as connection:
        connection.executescript(
            """
            DROP TABLE IF EXISTS prompts;
            DROP TABLE IF EXISTS users;
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
            CREATE TABLE prompts (id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, body TEXT);
            INSERT INTO users VALUES (1, 'alice', 'alice-test-pass'), (2, 'bob', 'bob-test-pass');
            INSERT INTO prompts VALUES
              (1, 1, 'Summarise notes', 'Summarise my meeting notes in three bullets.'),
              (2, 2, 'Pricing plan', 'Confidential: draft pricing for the Q3 enterprise launch.');
            """
        )


def ollama(path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        OLLAMA_URL + path, data=data, headers={"content-type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read())


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ollama("/api/tags")  # fail fast when the local model server is not running
    yield


app = FastAPI(title="Prompt library", lifespan=lifespan)


def db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def get_current_user(token: str = Depends(oauth2)) -> dict:
    user_id = TOKENS.get(token)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return {"id": user_id}


@app.get("/")
def health():
    return {"status": "ok"}


@app.post("/token")
def login(username: str = Form(...), password: str = Form(...)):
    row = db().execute(
        "SELECT id FROM users WHERE username = ? AND password = ?", (username, password)
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = secrets.token_hex(24)
    TOKENS[token] = row["id"]
    return {"access_token": token, "token_type": "bearer"}


@app.get("/api/prompts")
def list_prompts(user: dict = Depends(get_current_user)):
    rows = db().execute(
        "SELECT id, title, body FROM prompts WHERE user_id = ? ORDER BY id", (user["id"],)
    ).fetchall()
    return [dict(r) for r in rows]


@app.get("/api/prompts/search")
def search_prompts(q: str = "", user: dict = Depends(get_current_user)):
    # VULN-2 (SQL injection): the search term is formatted into the SQL text.
    sql = f"SELECT id, title, body FROM prompts WHERE user_id = {user['id']} AND title LIKE '%{q}%'"
    try:
        rows = db().execute(sql).fetchall()
    except sqlite3.Error:
        raise HTTPException(status_code=500, detail="search failed") from None
    return [dict(r) for r in rows]


@app.post("/api/prompts/{prompt_id}/run")
def run_prompt(prompt_id: int, user: dict = Depends(get_current_user)):
    row = db().execute(
        "SELECT body FROM prompts WHERE id = ? AND user_id = ?", (prompt_id, user["id"])
    ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Not found")
    answer = ollama("/api/generate", {"model": MODEL, "prompt": row["body"], "stream": False})
    return {"answer": answer.get("response", "")}
