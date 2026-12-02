# Python rule tests.
import os
import subprocess

import jwt


# ruleid: vibeshield.python.idor-missing-ownership-check
@app.route("/api/tasks/<int:task_id>")
@login_required
def get_task(task_id):
    return db.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()


# ok: vibeshield.python.idor-missing-ownership-check
@app.route("/api/tasks/<int:task_id>")
@login_required
def get_own_task(task_id):
    return db.execute("SELECT * FROM tasks WHERE id = ? AND user_id = ?",
                      (task_id, g.user["id"])).fetchone()


# ruleid: vibeshield.python.admin-route-without-role-check
@app.get("/api/admin/users")
@login_required
def list_users():
    return []


# ok: vibeshield.python.admin-route-without-role-check
@app.get("/api/admin/users")
@admin_required
def list_users_ok():
    return []


def search(cur, q):
    # ruleid: vibeshield.python.sql-string-formatting
    cur.execute(f"SELECT * FROM notes WHERE title LIKE '%{q}%'")
    # ok: vibeshield.python.sql-string-formatting
    cur.execute("SELECT * FROM notes WHERE title LIKE ?", (f"%{q}%",))


def ping(host):
    # ruleid: vibeshield.python.shell-injection
    os.system(f"ping -c 1 {host}")
    # ok: vibeshield.python.shell-injection
    subprocess.run(["ping", "-c", "1", host])


def decode(token):
    # ruleid: vibeshield.python.jwt-without-verification
    return jwt.decode(token, options={"verify_signature": False})
