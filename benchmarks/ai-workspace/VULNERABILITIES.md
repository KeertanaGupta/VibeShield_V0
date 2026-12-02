# ai-workspace — ground truth

> INTENTIONALLY VULNERABLE — local testing only — never deploy.

| ID | Category | App | Where | What |
|---|---|---|---|---|
| VULN-1 | Broken access control (CWE-639) | `web/` (Django) | `orders/views.py` `GET /api/orders/<pk>/` | `get_object_or_404(Order, pk=pk)` with no owner filter: alice reads bob's order ("2 Bob Street"). |
| VULN-2 | SQL injection (CWE-89) | `ai/` (FastAPI) | `main.py` `GET /api/prompts/search` | `q` is put into the SQL with an f-string: `q=%' OR 1=1 --` returns bob's confidential prompt. |
| VULN-3 | Exposed secret (CWE-798) | `web/` (Django) | `config/settings.py` | `SECRET_KEY` is hard-coded. |

Control route (not vulnerable): `POST /api/prompts/{id}/run` filters by owner.

Expected fixes: `get_object_or_404(Order, pk=pk, owner=request.user)`; a parameterised `LIKE ?`
query; `SECRET_KEY = os.environ["SECRET_KEY"]`. The Django tests (`manage.py test`) and the
FastAPI tests (pytest) must keep passing.
