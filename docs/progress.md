# VibeShield — Progress

Updated at the end of every feature. The build order follows design doc §19.

## Status

| # | Step | Status |
|---|---|---|
| A | Design: decisions, architecture, CLAUDE.md | ✅ Approved 2026-12-02 |
| 0 | Foundation: Compose, Django + 8 apps + 17 models, Celery + 6 queues, Next.js | ✅ Done 2026-12-02 |
| 12 + 14 | Tool Executor with audit logging | ✅ Done 2026-12-02 |
| 16 | LLM Gateway | ✅ Done 2026-12-02 |
| 13 | Async queues + scan lifecycle API | ✅ Done 2026-12-02 |
| 11 | Agent Orchestrator | ✅ Done 2026-12-02 |
| 2, 1 | Authentication; Projects + GitHub repository connection | ✅ Done 2026-12-02 |
| 20 (part) | First 2–3 benchmark apps | ✅ Done 2026-12-02 (3 apps) |
| 4 | Static scanners | ✅ Done 2026-12-02 |
| 3, 5 | Mapper Agent, Security Analyzer Agent | ✅ Done 2026-12-02 |
| 6 | Investigation Agent | ✅ Done 2026-12-02 |
| 7 | Docker sandbox + Validation Agent | ✅ Done 2026-12-02 |
| 8, 9 | Remediation Agent, Test/Verification Agent | ✅ Done 2026-12-02 |
| 10 | Human approval + GitHub PR | ✅ Done 2026-12-02 |
| 15 | Dashboard pages (alongside each feature) | |
| ★ | Milestone: end-to-end broken access control slice | 🟡 Ready; needs Keertana's approval click (+ GITHUB_TOKEN for a real PR) |
| 15 | Remaining categories | ✅ All five categories run through the full loop (Features 4–10) |
| 17 | Proof-backed reports | ✅ Done 2026-12-02 |
| 19 | AI security memory | ✅ Done 2026-12-02 |
| 20 | Full benchmark + comparison | ⏭ Next |
| stretch | 18 Diff rescans, WebSockets | |

## Feature 0: Foundation
- `docker-compose.yml` has 6 services: `postgres` (pgvector, PostgreSQL 17), `redis`, `backend`, `worker-core`, `worker-sandbox` and `frontend`. Postgres and Redis aren't published to the host. Ports 8000 and 3000 are bound to 127.0.0.1 only.
- Django 5.2 project `vibeshield`:
  - Settings are read from environment variables.
  - All 8 apps are created, with the 17 models from architecture §3.1 (`AUTH_USER_MODEL = projects.User`).
  - The pgvector extension and an HNSW index are set up on `CodeChunk.embedding`.
  - The admin is available for every model.
- Celery has 6 queues, and `vibeshield/queues.py` maps each task type to its queue. `worker-core` consumes the scan, analysis, investigation and remediation queues. `worker-sandbox` consumes the validation and testing queues. `manage.py check_queues` pings every queue.
- `GET /api/health/` checks the database and Redis.
- The Next.js 16 frontend (TypeScript, Tailwind) proxies `/api/*` to Django and has a home page that polls backend health.

### Verified (2026-12-02)
- `docker compose up -d --build`: all 6 services are up, and migrations apply on start, including `CREATE EXTENSION vector`.
- Backend: `pytest` gives **24 passed**. `ruff check` and `ruff format --check` are clean. `makemigrations --check` reports no changes.
- `manage.py check_queues`: all 6 queues answered. `validation_queue` and `testing_queue` were answered by `worker-sandbox`, and the other four by `worker-core`.
- `GET /api/health/` returns `{"database":"ok","redis":"ok"}`, both directly on :8000 and through the Next.js proxy on :3000.
- http://localhost:3000 shows "Backend: healthy". Frontend `eslint` and `tsc --noEmit` are clean.

## Feature 12 + 14: Tool Executor and audit trail
- `tools/registry.py`:
  - The catalog of all 23 tools from design doc §11, each with a Pydantic argument model that rejects unknown arguments.
  - Tools are attached with `@tool(...)`. Tools that aren't implemented yet are registered **disabled**.
- `tools/permissions.py`: the per-agent whitelist (architecture §7.2). GitHub tools are system-only.
- `tools/sync.py`: mirrors the registry and whitelist into the `Tool` and `Agent` tables after every `migrate` (also `manage.py sync_tools`).
- `tools/executor.py`: `execute_tool(name, args, caller=..., agent_task=...)` runs the full pipeline:
  - The tool exists and is enabled. A disabled `Tool` row works as an admin kill switch.
  - The caller is on the whitelist.
  - The arguments match the schema.
  - Guards pass. `resolve_in_workspace` blocks absolute paths, `..` and symlink escapes.
  - Approval-gated tools need an approved `Approval`.
  - The tool then runs. Any exception is recorded instead of crashing the agent loop.
  - **Every call, including denied ones, writes one `ToolExecution` row**: tool name, caller, arguments, status, reason, output (truncated at 64 KB), sha256, duration and error.
- The workspace and scan come from the AgentTask, never from LLM arguments.
- Repository tools are implemented: `list_files`, `read_file`, `search_code` (text mode; semantic mode comes with Feature 6) and `inspect_git_diff` (commit refs only, fixed argv, no shell).
- Added a `workspaces` volume (`/workspaces/scan-<id>/repo`), git in the backend image and a read-only audit view in the admin.
- **Verified:** **63 passed**, ruff clean. The tests cover unknown, non-whitelisted, disabled and invalid-argument calls, path and symlink escapes, failure, timeout, truncation, and the approval gate (missing, rejected and approved).

## Feature 16: LLM Gateway (+ agent runtime)
- `vibeshield/llm/`:
  - `LLMGateway.complete(...)` picks the provider from settings, enforces the **per-scan token budget**, retries transient errors with backoff and adds token usage to `Scan.llm_tokens_used`. It never executes tools.
  - The neutral message format is in `types.py`. Each provider translates it into its own API format.
- **Providers:**
  - `mock`: scripted, deterministic, used by all tests. Agents can register a default heuristic script, so the pipeline runs with no API key.
  - `ollama`: `qwen3:8b` chat plus `nomic-embed-text` embeddings. Checked live from a container: 768 dimensions.
  - `anthropic`: SDK 2.16.0, default model `claude-sonnet-5-5`. One Messages API turn per call.
    - The effort level is set explicitly (`LLM_EFFORT`, default `medium`).
    - Server-side refusal fallbacks are on (`fallbacks: "default"`, beta `server-side-fallback-2026-07-01`), because security content can trip the safety classifiers.
    - `stop_reason` is checked before content is read.
    - Assistant blocks are replayed verbatim, so thinking blocks are preserved.
    - Credentials come only from `ANTHROPIC_API_KEY` in `.env`.
- **Embeddings:** `FakeEmbedder` (a deterministic hashed bag of tokens; similar code ends up closer) and `OllamaEmbedder`.
- `agents/schemas.py`: `TaskEnvelope` (the shape from design doc §6) and `AgentResult` (status, evidence, tool_calls, confidence, next_action, output), both Pydantic.
- `agents/runtime.py` (`run_agent`) runs the LLM ↔ Tool Executor loop:
  - The model sees only its whitelisted, enabled tools plus `submit_result`.
  - Invalid results go back to the model as tool errors, within the 8-iteration cap.
  - A refusal, the iteration limit or an LLM error fails the `AgentRun`.
  - Tool output reaches the model as untrusted data, under a fixed security notice in the system prompt.
- **Verified:** **86 passed**, ruff clean. The provider tests use fake clients, so there are no network calls.

## Features 13 + 11: Async processing, scan lifecycle API and Orchestrator
- `agents/state_machine.py`:
  - The task, finding and scan transition tables from architecture §6, in one place.
  - `transition()` locks the row (`select_for_update`), rejects illegal moves (`IllegalTransition`) and writes a `StateTransition` audit row (D-029).
- `agents/orchestrator.py` is the only place that creates tasks or changes state:
  - **Creating tasks:** `create_task` sets the agent, the queue, `max_attempts = 3`, a timeout, and `sandbox_only` for runtime tasks. The task is enqueued only after the database transaction commits.
  - **Running tasks:** `execute_task` is idempotent (a duplicate delivery is skipped). Each run increments `attempt` and calls the registered handler.
  - **Failures:** retries use back-off; a timeout (`SoftTimeLimitExceeded`) is retried; a non-retryable error fails the task immediately.
  - **Next step:** after each completed task, a deterministic policy (D-030) decides what runs next. The LLM's `next_action` is never trusted directly.
  - **Human gate:** `HUMAN_REVIEW` gate tasks wait in `waiting_approval`. `record_review()` records an `Approval`. Only an approval creates `CREATE_PULL_REQUEST`; a rejection leads to `patch_rejected`.
  - **Closing the scan:** the scan moves to `awaiting_review` while fixes wait for a human, and to `completed` or `failed` when nothing is left.
  - `cancel_scan` cancels all open tasks.
- `agents/handlers.py`: one handler per task type. Features plug their handlers in here.
- `agents/tasks.py`: a single Celery task, `agents.execute_agent_task`. It's routed by task type to the 6 queues, with soft and hard time limits taken from the task.
- **Scan API** (`/api/scans/`): create (owner only, authorized repository only, one active scan per project), list (`?project=`), detail (finding and task counts), `cancel/`, `tasks/` (with agent runs), `findings/` and `audit/` (transitions and tool calls).
- **Verified:** **112 passed**, ruff clean. The tests cover:
  - The full happy path through to the PR, plus refuted, static-only, inconclusive, not-reproduced, fix-retry and fix-failed outcomes.
  - Task retries and exhausted retries, non-retryable errors, a missing handler, and rejected reviews.
  - Illegal transitions, cancelling a scan, idempotent task execution, Celery routing after commit, and API ownership checks.

## Features 2 + 1: Authentication, projects and repository connection (+ dashboard pages)
- **Auth:** session cookie plus CSRF (D-032). Endpoints: signup, login, logout, `me` (GET, and PATCH for profile and GitHub username).
- **Projects API** (`/api/projects/`): CRUD, owner-only. `scan_settings` is validated against a Pydantic schema; shell operators are rejected in `start_command`, and accounts are test-only.
- `POST /api/projects/{id}/repository/`:
  - **GitHub:** the configured token's account must be the user's GitHub account, and it must have `admin` or `push` access on the repo. The evidence is stored on the `Repository`.
  - **Local benchmark (D-031):** connects an app from `benchmarks/`.
  - `GET /api/benchmarks/` lists the available benchmark apps.
- `integrations/github.py`: a token-based REST client behind an interface. It also has the branch, file and PR calls for Feature 10. The token is never put in URLs or on disk.
- `integrations/prepare.py` (the `PREPARE_REPOSITORY` handler):
  - Clones with hardened git: no file protocol, no hooks, no symlinks.
  - The token goes in a per-command HTTP header only.
  - Local benchmarks are copied and committed.
  - The commit SHA is recorded on the Scan.
- **Dashboard:**
  - `/login`, `/signup`.
  - `/projects`: list and create.
  - `/projects/[id]`: connect a GitHub repo or a benchmark, start a scan, scan history.
  - `/scans/[id]`: status, phase bar, findings table and agent activity, polled every 3 s while active.
- **Verified:**
  - **141 backend tests pass.** ruff, eslint and tsc are clean.
  - In the browser: logged in through the proxy with CSRF, created a project, and saw a clear error when connecting a GitHub repo without `GITHUB_TOKEN`.

## Feature 20 (part): First benchmark apps
- 3 intentionally vulnerable Express apps in `benchmarks/`: `orders-idor` (the milestone target), `notes-sqli` and `admin-portal`. Between them they have 7 vulnerabilities covering all five categories, plus 1 control route.
- Each app has:
  - A README with the "intentionally vulnerable, local only" banner.
  - `VULNERABILITIES.md` and `ground_truth.json`, with machine-checkable exploit `check`s.
  - Seed test users and `node:test` functional tests.
  - A `package-lock.json`, a Dockerfile, and a `docker-compose.yml` bound to 127.0.0.1.
- `benchmarks/_tools/verify_exploits.mjs` is the exploit oracle used by the benchmark harness.
- **Verified in containers:**
  - Tests pass: 6/6, 6/6 and 4/4.
  - All 4 runtime exploits reproduce.
  - The oracle shows 200 → 403 after a manual fix.

## Feature 4: Static scanners
- The tools `run_semgrep`, `run_secret_scan` and `run_dependency_scan` (in `tools/impl/security.py`) all return one normalized finding format: scanner, rule, category, CWE, OWASP, severity, confidence, file and lines, snippet, fingerprint, and extra fields.
- **Custom vibe-coding Semgrep rules** cover: IDOR without an ownership check, admin routes without a role check, SQL built from strings (taint), command injection, reflected XSS, unsigned base64 tokens, `jwt.decode` without verify, JWT `none`, `Math.random` tokens, and wildcard CORS with credentials.
- The `RUN_STATIC_SCANS` handler is deterministic (no LLM). It runs the three tools through the Tool Executor as `security_analyzer`, so they're audited, and respects `enabled_categories`.
- **Measured against the benchmark ground truth:** all 7 known vulnerabilities are detected statically, with **no false positives**, and the protected admin route is not flagged.
  - Semgrep: IDOR, missing admin check, SQL injection, forgeable token.
  - gitleaks: both secrets.
  - osv-scanner: lodash only.
- **Verified:** **152 passed**; the scanner tests run the real binaries. ruff is clean. The exploits still reproduce on Express 5.

## Features 3 + 5: Mapper Agent and Security Analyzer Agent
- **Application tools** (in `tools/impl/application.py`) parse files statically and never import or run app code:
  - `detect_framework`: Express, Next.js, Fastify, Koa, Nest or Hono, plus databases, auth libraries and scripts.
  - `discover_routes`: Express routes with their middleware and the `auth_guarded`/`role_guarded` flags, mount prefixes, and Next.js `route.ts` handlers.
  - `inspect_dependencies`: resolved versions from the lockfile.
  - `inspect_config`: `.env` keys only, JSON config with sensitive values redacted.
- **Mapper (`MAP_APPLICATION`):** builds a deterministic map, then an LLM pass adds auth, data flows and sensitive routes. The result is stored on `Scan.app_map`. If the LLM fails, a heuristic map is used and the task is marked inconclusive.
- **Security Analyzer (`ANALYZE_FINDINGS`):**
  - Deduplicates scanner candidates by fingerprint and attaches the route that contains each one.
  - An LLM pass decides keep, severity, confidence, title and rationale for each candidate. It may add up to 5 candidates, but only at file locations that exist.
  - Creates `Finding` rows (status `candidate`, with CWE and OWASP) plus scanner and reasoning `Evidence`. This step is idempotent per fingerprint.
- **Prompts** are versioned files: `agents/prompts/mapper.v1.md` and `security_analyzer.v1.md`. Repository data goes into prompts in `<data>` blocks marked as untrusted.
- **Mock default scripts:** each agent registers a deterministic heuristic, so a full scan runs with `LLM_PROVIDER=mock` and no API key.
- Celery workers re-sync the tool registry on start, so new tools are enabled without a migration.
- **Verified:**
  - **163 passed**, ruff clean.
  - **Live run from the dashboard** on `orders-idor`, through Celery: PREPARE → MAP → STATIC → ANALYZE created 3 findings: IDOR on `GET /api/orders/:id` (A01, CWE-639), the hard-coded secret (A07, CWE-798) and lodash (A06). The scan stops at INVESTIGATE because that handler comes next, in Feature 6.

## Feature 6: Investigation Agent (+ pgvector semantic search)
- **Code index** (`scans/indexing.py`): during `PREPARE_REPOSITORY`, source and config files are split into 40-line windows (10-line overlap) and embedded through the gateway into `CodeChunk.embedding` (768-dimension pgvector with an HNSW index). If embedding fails, indexing is skipped and preparation continues.
- **Semantic search:** `search_code(mode="semantic")` ranks chunks by pgvector cosine distance and returns path, lines, similarity and content.
- **Investigation Agent (`INVESTIGATE_FINDING`):**
  - First it gathers context deterministically: the finding, the scanner evidence, the route and auth from the app map, the code at the finding (recorded as `code_snippet` evidence) and semantically related code.
  - The LLM can then read more code and decides `verdict` (supported, refuted or inconclusive), with related code, an **exploit hypothesis** (method, path, actor, target, vulnerable and fixed signals) and a fix hint.
  - The finding's confidence is updated from the result.
- **Verified:**
  - **176 passed** (`git log` has the commit).
  - **Live scan through Celery** on `orders-idor`: IDOR was investigated as supported and sent to `VALIDATE_FINDING`. The secret and lodash findings were confirmed from static evidence and sent to `GENERATE_PATCH`. Those steps come in Features 7 and 8.

## Feature 7: Docker sandbox and Validation Agent
- `docker-proxy` (filtered Docker API) runs on its own internal network, and only `worker-sandbox` can reach it.
- **Lifecycle** (`sandbox/lifecycle.py`): build, snapshot, run on the internal network, health check, destroy, plus a reaper on start-up. Details are in D-034.
- **Runtime tools:**
  - `start_sandbox`: idempotent per task.
  - `send_http_request`: path only, with a header allowlist and no CR/LF. Sessions come from `as_user` and are injected and redacted by the tool.
  - `read_sandbox_logs` and `stop_sandbox`.
  - Whitelisted only for `validation` and `test_verification`.
- **Validation Agent:**
  - Starts the sandbox, runs a deterministic playbook, then lets the LLM try more. Any LLM claim must replay.
  - The sandbox is stopped in a `finally` block.
  - Every request and response is stored as `http_exchange` evidence (phase `before_fix`).
  - The output includes a replayable `regression_check`.
- **Live results (real Docker, mock LLM):** every runtime ground-truth vulnerability was **confirmed**:
  - `orders-idor`: alice → `GET /api/orders/201` returned bob's order (200).
  - `notes-sqli`: SQL injection in `/api/notes/search?q=`, and the forged base64 token was accepted.
  - `admin-portal`: alice (role `user`) → `GET /api/admin/users` returned 200.
  - 0 containers or images were left behind.
- **Verified:** **197 tests** pass (195 unit tests, plus 2 real-Docker tests run in `worker-sandbox` with `pytest -m sandbox`). ruff is clean. The isolation probe is described in D-034.

## Features 8 + 9: Remediation Agent and Test/Verification Agent
- **Tools:**
  - `create_patch`: structured edits → git diff → `Patch` vN.
  - `apply_patch_to_workspace`: an isolated copy.
  - `generate_diff`: the final diff, including the regenerated lockfile.
  - `run_unit_tests` and `run_integration_tests`: run in the sandbox.
  - `run_security_regression`: replays the exploit, or re-scans.
- **Remediation Agent (`GENERATE_PATCH`):** context is the finding, the code, the exploit, the fix hint and the previous attempt's feedback, plus deterministic `suggested_edits`. The LLM reads code and calls `create_patch`.
- **Test/Verification Agent (D-011):**
  - `RUN_TESTS`: apply the patch, start the sandbox, run the tests, run the regression check, always stop the sandbox, and record `TestRun` rows.
  - `RECORD_VERIFICATION`: a deterministic verdict; marks the patch `tested_ok` or `tested_failed`, stores the final diff, and records `after_fix` evidence.
- **Live closed loop** (real Docker, mock LLM, 3 benchmarks):
  - **6 of 7 vulnerabilities were fixed and verified, then stopped at human review.**
  - `orders-idor` IDOR: exploit **200 → 403**, unit tests 6/6. The fix is a one-line ownership check.
  - lodash: 4.17.15 → 4.18.1, with the lockfile regenerated in the sandbox.
  - Secrets moved to environment variables, SQL injection parameterized, admin route given `requireAdmin`.
  - The forged-token flaw ended as `fix_failed` (no heuristic exists; it needs a real LLM).
- **Verified:** 213 unit tests plus 2 real-Docker tests pass. ruff is clean.

## Feature 10: Human approval and GitHub PR (+ finding page)
- **APIs:** `GET /api/findings/{id}/` returns the finding, evidence, patches with diffs, test runs, approvals, PRs, tasks and the proof (exploit before and after). `POST /api/findings/{id}/review/` takes `{decision: approved|rejected, comment}`, owner only. Only an approval leads to `CREATE_PULL_REQUEST`.
- **GitHub tools:**
  - `create_branch` commits the tested, patched workspace and pushes it. The token is passed in a per-command header only.
  - `create_pull_request` opens the PR through the REST client.
  - Both are system-only. The executor requires an `Approval` for **this finding and this patch**, and the patch must be `tested_ok`.
- **`CREATE_PULL_REQUEST` handler:** the PR description contains the OWASP and CWE category, the exploit request with its status before and after (e.g. 200 → 403), the test results, the rationale and who approved it, plus a rotation warning for secrets. For local benchmarks the patch is exported instead (D-036).
- **Dashboard `/findings/[id]`:** the review card (Approve & open PR, Reject), the proof card (before/after), the patch diff viewer, tests, the evidence timeline and agent tasks.
- **Verified:** **228 passed**, tsc and eslint clean. In the browser, finding F-14 shows the proof (200 → 403), the patch and the review gate. **Approving is left to Keertana.**

## ★ Milestone: how to finish the end-to-end slice
- **Offline (no token needed):**
  1. Open http://localhost:3000/findings/14/ (IDOR on `orders-idor`).
  2. Click **Approve & open PR**. The finding moves to `pr_opened` and the patch is exported.
- **With a real GitHub PR:**
  1. Push `benchmarks/orders-idor` to a **private** GitHub repository you own.
  2. Add a fine-grained `GITHUB_TOKEN` (see `.env.example`), then run `docker compose up -d`.
  3. Set your GitHub username in the profile (`PATCH /api/auth/me/`, or sign up with it).
  4. Connect the repository in the project page, start a scan, and approve the verified finding. VibeShield then opens the PR.

## Feature 17: Proof-backed reports
- `GET /api/scans/{id}/report/?output=html|pdf|json` (owner only; `format` is reserved by DRF). Built by `findings/report.py` and rendered from the `findings/report.html` template; PDFs come from WeasyPrint 70.
- **Summary** by severity:
  - total, confirmed, fixed and pending (confirmed but not yet verified fixed);
  - plus awaiting review and rejected.
- **Each finding** shows:
  - OWASP 2021 category and name, CWE, location, confidence and source;
  - the **exploit request**, the status **before** and **after** the fix (e.g. 200 → 403), or the static re-check result;
  - the patch rationale and a colored diff;
  - the human review and the PR.
- The dashboard scan page has Report (HTML), PDF and JSON buttons.
- **Verified:**
  - 233 tests pass, including the summary counts, OWASP/CWE mapping, proof content, that the PDF starts with `%PDF`, and API ownership.
  - The live report for scan 7 (`orders-idor`) shows 3 total, 3 confirmed and 3 fixed.

## Feature 19: AI security memory (D-037)
- A `SecurityRule` model (19th model) and `findings/memory.py`: rules are learned when a finding is verified fixed, then written into the approved PR or the exported patch. They go into `.cursorrules`, `CLAUDE.md`, `AGENTS.md` and `.github/copilot-instructions.md`, inside a marker-delimited managed block; user text outside the markers is preserved.
- API: `GET /api/projects/{id}/security-rules/`.
- **Verified:** 33 tests in the findings and integrations suites pass, covering rule generation, merge, idempotency, the export containing the rules, and the API.

## Real-repository support (D-038)
- **Sandbox:** build step, helper services (Postgres, MySQL, MongoDB, Redis), setup commands, environment variables, and cookie or form login with custom field names.
- **Dashboard:** a "Sandbox settings" form on the project page.
- **Fixer:**
  - The IDOR heuristic now detects how the app identifies the current user (`req.session.userId`, `req.user.id`, …) and the owner column (`owner_id`).
  - The secret heuristic names the variable from its context (`SESSION_SECRET`) and is TypeScript-safe.
- **New benchmark `invoices-pg`** (realistic): TypeScript build, PostgreSQL, migrations, cookie sessions, login with `email`. Its ground truth is an IDOR and a hard-coded session secret.
- **Live result:** both findings were **confirmed, fixed and verified** (exploit 200 → 403, 5 functional tests pass after each fix).
- **Verified:** 250 tests plus 2 real-Docker tests pass; ruff, tsc and eslint are clean.
- **How to use it on your own repo:**
  1. Connect it through GitHub.
  2. Fill in **Sandbox settings** (build and start commands, services, setup commands, env, test users and login).
  3. Start a scan.

## Monorepo support (D-039) and Ollama-powered agents (D-040)
- **Monorepos:**
  - App detection with roles; the sandbox runs the primary app (`app_root`, editable in Sandbox settings).
  - Dependencies installed for every app; tests run for each app a fix touches (frontend: tests plus `vite build`).
  - Frontend Semgrep rules; frontend findings confirmed statically and verified by re-scanning.
  - A React XSS heuristic fix.
- **New benchmark `fullstack-notes`:** `backend/` (Express, IDOR) and `frontend/` (Vite + React, XSS). Both apps' tests pass and the frontend builds.
- **Ollama:**
  - The agents now run on `qwen3:8b` locally, with a context and reply size sized for an 8 GB GPU.
  - Deterministic fallbacks keep scans moving when the local model produces invalid output.
  - A stale-task watchdog retries tasks whose worker died.
  - Note: Ollama scans are much slower than the mock (minutes per agent step).
- **Verified:** 262 tests pass, 13/13 Semgrep rule tests pass, and tsc and eslint are clean.

## Known issues / notes
- The frontend dev server in Docker doesn't always pick up file edits made on Windows. After changing frontend code, run `docker compose restart frontend`. (This was also why the AI security memory card seemed missing; it renders fine.)
- **Remaining work:**
  - Feature 20: grow the benchmark to 8–10 apps, and build the Semgrep-only vs LLM-only vs VibeShield comparison harness.
  - Feature 18 (stretch): diff-based rescans and WebSockets.
  - Milestone: Keertana approves finding F-14 in the UI. A real GitHub PR also needs `GITHUB_TOKEN`.
- **To connect a real GitHub repository**, Keertana adds a fine-grained token to `.env` as `GITHUB_TOKEN`; `.env.example` explains which permissions it needs. Then run `docker compose up -d`.
- The docker-socket-proxy is not added yet; it comes with Feature 7. Nothing can reach Docker yet.
- `frontend/AGENTS.md` is generated by Next.js and points agents to the bundled Next.js 16 docs. Keep it.

## Python language adapter (D-041)
- **Sandbox:** new base image `vibeshield-sandbox-base:1` (Python 3.12 + Node 24). Build it once:
  `docker compose --profile build-only build sandbox-base`.
- **Python apps** are detected (Django, FastAPI, Flask, …), get their own virtualenv, start with an inferred command, and are tested with pytest. Python routes are mapped and five Python Semgrep rules were added.
- **Agent loop:** the model is told to submit when its iterations are nearly spent.
- **New benchmark `flask-tasks`** (Flask + SQLite): IDOR, SQL injection via f-string, hard-coded `SECRET_KEY`, PyYAML 5.3.1. In the sandbox image its 6 pytest tests pass, and both runtime exploits work before a fix (alice reads bob's task; `q=%' OR 1=1 --` returns every task).
- **Ollama scan S-16 (invoices-pg):** finished end to end on `qwen3:8b`. Both findings were fixed and verified and are waiting for human review. Validation and Remediation succeeded with the model. Mapper, Analyzer and Investigation ran out of iterations and used the deterministic fallback, which is what the new nudge targets.
- **Verified:** 273 backend tests and 2 real-Docker sandbox tests pass, 18/18 Semgrep rule tests pass, and ruff is clean.
- **Try it:**
  ```powershell
  docker compose exec backend python manage.py scan_benchmark flask-tasks --timeout 3600
  ```
- **Live Ollama scan S-17 (flask-tasks):** finished end to end.
  - **Found:** the IDOR and the SQL injection, both **confirmed by real attacks** in the sandbox, plus 4 vulnerable packages (PyYAML 5.3.1, flask, pytest, pygments).
  - **Fixed and verified:** the 4 dependency findings, which are waiting for human review.
  - **Fix failed:** the IDOR and the SQL injection. `qwen3:8b` either ran out of turns or submitted without creating a patch, and Python has no deterministic fallback fixer yet.
  - **Missed:** the hard-coded `SECRET_KEY`, because there is no Python secret rule and gitleaks didn't flag it.
  - The Analyzer ran out of turns and kept all candidates, so nothing was wrongly dropped.
- **Gaps for real Django + FastAPI + React projects:** one backend runs per sandbox; no Django CSRF session login; Django `manage.py test` isn't run; no Ollama stand-in inside the sandbox; no Python fallback fixes or secret rule.
- **Next:** close those gaps, then the Java (Spring), PHP (Laravel) and Go adapters.

## Python made as solid as Node (D-042, D-043)
- **Fixes no longer depend on the model:** deterministic Python fixes for IDOR (Flask, FastAPI, Django), f-string SQL injection, hard-coded secrets and `requirements.txt` upgrades. The fallback also runs when the model finishes without creating a patch.
- **Detection:** new Semgrep rules for Python hard-coded secrets and Django views without an owner filter. Django `urls.py` routes are linked to their view functions.
- **Monorepos with several backends:** each finding is tested in the backend that contains it, with optional per-app settings (dashboard: "Per-app settings").
- **Django:** CSRF session login, `manage.py test`, automatic `migrate` and `ALLOWED_HOSTS`. Setup commands now run inside the app container, so SQLite migrations persist.
- **Apps that use Ollama:** tick the `ollama` service; an offline stand-in answers on `localhost:11434` / `OLLAMA_HOST`.
- **Sandbox image v2.** Rebuild once: `docker compose --profile build-only build sandbox-base`.
- **New benchmark `ai-workspace`:** Django + FastAPI (calls Ollama) + React. In the sandbox image, Django's 4 tests and FastAPI's 5 tests pass, the Django IDOR (CSRF login) and the FastAPI SQL injection both work, and the app runs against the Ollama stand-in.
- **Try it:**
  ```powershell
  docker compose exec backend python manage.py scan_benchmark ai-workspace --timeout 5400
  ```

## Built-in agents by default, zero-config scans, real-repo fixes, new dashboard (D-044 … D-048)
- **No model needed:** `.env` is back on the deterministic agents (mock). Scans take minutes instead of an hour.
- **Zero configuration (D-046):** start, build, port, services, setup, login and sign-up routes are detected. Two throwaway test accounts are created per sandbox. Sandbox settings are a collapsed "Advanced settings" section.
- **Dependencies install once per scan (D-045)** while the dependency files are unchanged.
- **Real repository, TaskFlow (D-047):**
  - First scan (S-23): 1 of 19 findings was fixed and became PR #1 on GitHub.
  - After the change (S-24, cancelled by Keertana partway): all 16 dependency findings got a fix (npm overrides). The three "missing ownership check" hits became one "No login" finding, proven and marked "Manual fix needed" with guidance.
- **Dashboard redesign (D-048):** checked in the browser at desktop and phone widths (no sideways scrolling on any page).
- **Verified:** 308 backend tests passed after D-047; findings tests (16) pass after the new findings endpoint. The frontend passes `tsc` and `eslint`. The Semgrep rule tests pass 20/20.
- **Known:** the frontend dev server in Docker does not hot-reload edits made on Windows. Run `docker compose restart frontend`. If styles look old, also clear the Next.js cache: `docker compose exec frontend sh -c "rm -rf .next/*"`.
- **Next:** one combined fix (and PR) per `package.json` for dependency findings; a full TaskFlow scan to completion.

## Faster scans, generated tests, per-user GitHub tokens (D-049 … D-051)
Built and tested by Keertana before committing, as she asked: changes stay local until she approves.
- **Faster scans (D-049):** all vulnerable packages of one lockfile / requirements file are one finding, one patch, one sandbox run and one PR. TaskFlow went from about 17 minutes to **about 3 minutes** (Keertana's measurement). Optional `SANDBOX_CONCURRENCY` in `.env` (default 1). The shared download cache was skipped to keep the Docker proxy's `VOLUMES` permission off.
- **Generated checks when a project has no tests (D-050):**
  - **Unit:** changed files parse or compile (node --check, JSON, tsc for changed TypeScript files, py_compile), plus `npm ls` / `pip check` after dependency changes.
  - **Integration:** a smoke test calls every GET route of the fixed app, anonymously and as a test user.
  - Only failures in files the fix changed count. Results are labelled "generated by VibeShield" on the finding page. Keertana confirmed the tests now run instead of "skipped".
- **Per-user GitHub tokens (D-051):** Settings → GitHub stores each user's own fine-grained token, checked with GitHub and encrypted (`cryptography` 50.0.2). It is used for that user's connect, clone, push and PR. The `.env` token stays a fallback for its owner. Keertana tested it with a second account (Chitresh).
- **Scope decision:** code-quality fixes (e.g. syntax errors) were discussed and **not** added. VibeShield stays within the five security categories.
- **Rebuild needed** after pulling (new Python dependency): `docker compose build backend`, `docker compose up -d`, `docker compose exec backend python manage.py migrate`.
