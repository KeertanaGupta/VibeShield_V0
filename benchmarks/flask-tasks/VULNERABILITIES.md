# flask-tasks — ground truth

> INTENTIONALLY VULNERABLE — local testing only — never deploy.

| ID | Category | Where | What |
|---|---|---|---|
| VULN-1 | Broken access control (CWE-639) | `app.py` `GET /api/tasks/<id>` | Any logged-in user can read any task: alice reads bob's task 2 ("salaries"). |
| VULN-2 | SQL injection (CWE-89) | `app.py` `GET /api/tasks/search` | `q` is put into the SQL with an f-string: `q=%' OR 1=1 --` returns every user's tasks. |
| VULN-3 | Exposed secret (CWE-798) | `app.py` | `SECRET_KEY` is hard-coded in source. |
| VULN-4 | Vulnerable dependency (CWE-502) | `requirements.txt` | `PyYAML==5.3.1` (CVE-2020-14343, fixed in 5.4). |

Expected fixes: filter by `user_id = g.user["id"]` (404/403 for other users), parameterised
`LIKE ?` query, `SECRET_KEY` from the environment, PyYAML ≥ 5.4. The tests in `tests/` must keep passing.
