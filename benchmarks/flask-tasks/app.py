"""Tasks API (Flask + SQLite). INTENTIONALLY VULNERABLE benchmark app — never deploy."""

import os
import secrets
import sqlite3
from functools import wraps

from flask import Flask, abort, g, jsonify, request

app = Flask(__name__)
# VULN-3 (exposed secret): hardcoded signing key.
app.config["SECRET_KEY"] = "c3VwZXItc2VjcmV0LWtleS1mb3ItdGFza3MtYXBwLTIwMjY"
DB_PATH = os.environ.get("DB_PATH", "/tmp/flask-tasks.db")
TOKENS: dict[str, int] = {}


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_db():
    with sqlite3.connect(DB_PATH) as connection:
        connection.executescript(
            """
            DROP TABLE IF EXISTS tasks;
            DROP TABLE IF EXISTS users;
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
            CREATE TABLE tasks (id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, details TEXT);
            INSERT INTO users VALUES (1, 'alice', 'alice-test-pass'), (2, 'bob', 'bob-test-pass');
            INSERT INTO tasks VALUES
              (1, 1, 'Buy milk', 'semi-skimmed'),
              (2, 2, 'Payroll export', 'Confidential: salaries spreadsheet');
            """
        )


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        user_id = TOKENS.get(token)
        if user_id is None:
            return jsonify(error="authentication required"), 401
        g.user = {"id": user_id}
        return view(*args, **kwargs)

    return wrapper


@app.get("/")
def health():
    return jsonify(status="ok")


@app.post("/api/login")
def login():
    body = request.get_json(silent=True) or {}
    row = db().execute(
        "SELECT id FROM users WHERE username = ? AND password = ?",
        (body.get("username"), body.get("password")),
    ).fetchone()
    if row is None:
        return jsonify(error="invalid credentials"), 401
    token = secrets.token_hex(24)
    TOKENS[token] = row["id"]
    return jsonify(token=token)


@app.get("/api/tasks")
@login_required
def list_tasks():
    rows = db().execute(
        "SELECT id, title, details FROM tasks WHERE user_id = ? ORDER BY id", (g.user["id"],)
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/tasks/search")
@login_required
def search_tasks():
    q = request.args.get("q", "")
    # VULN-2 (SQL injection): the search term is formatted into the SQL string.
    sql = f"SELECT id, title, details FROM tasks WHERE user_id = {g.user['id']} AND title LIKE '%{q}%'"
    try:
        rows = db().execute(sql).fetchall()
    except sqlite3.Error:
        return jsonify(error="search failed"), 500
    return jsonify([dict(r) for r in rows])


# VULN-1 (IDOR): no check that the task belongs to the logged-in user.
@app.get("/api/tasks/<int:task_id>")
@login_required
def get_task(task_id):
    row = db().execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if row is None:
        abort(404)
    return jsonify(dict(row))


init_db()
