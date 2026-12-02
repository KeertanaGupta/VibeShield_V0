# CLAUDE.md — VibeShield

Rules and conventions for every Claude Code session in this repository.

## Start of every session
1. Read `CLAUDE.md`, `docs/architecture.md`, `docs/decisions.md` and `docs/progress.md`, in that order.
2. Tell Keertana where we are, what comes next, and any open questions. Then wait for her direction.

The repository is the only memory between sessions. Keep these docs accurate.

## Source of truth
- `VibeShield_Agentic_Security_Workflow.docx` (the design document) is authoritative.
- `docs/architecture.md` is the buildable design derived from it.
- `docs/decisions.md` records every decision.
- If a request conflicts with the design document, follow the document and tell Keertana.
- If the document is silent, don't guess: list the gap, propose a default and ask.

## How we work (per feature, in the build order of design doc §19)
**Autonomous mode (D-027):** Keertana asked Claude to choose the recommended option at every step and keep building without stopping for approval. Record each choice in `docs/decisions.md` and each plan or result in `docs/progress.md`.
1. **Plan:** what you'll build, which files you'll touch, and how to check it. Write it in `docs/progress.md`.
2. **Build:** code plus tests. Tests use the mock LLM and the fake embedder.
3. **Verify:** run the tests and linters, and check that `docker compose up` still works. Fix failures. Never claim something works without having run it.
4. **Show:** a summary in `docs/progress.md`, plus exact commands or URLs so Keertana can see it working.
5. **Commit and push** once verified:
   - Update `docs/progress.md` (and this file if conventions changed).
   - Commit directly to `main` with a Conventional Commit message, e.g. `feat(tool-executor): add whitelisted tool execution with audit log`.
   - Push to `origin` (`https://github.com/KeertanaGupta/VibeShield_V0`).
   - Rules: no feature branches, no PRs for our own work, never force-push, never rewrite history.
- On ambiguity, or a needed deviation from the design document, choose the recommended option, record it in `docs/decisions.md` and continue. Never take destructive steps (deleting user data, force-pushing, rewriting history). Use reversible alternatives instead.
- Docker Desktop's data lives on `E:\DockerData` (D-028), because C: is nearly full.
- Record new decisions in `docs/decisions.md` (ID, date, status, decision, reason).
- Don't start an agent before its foundation exists: Tool Executor, LLM Gateway, queues and the Orchestrator.
- Don't add vulnerability categories beyond broken access control until the end-to-end milestone works.

## Non-negotiable design rules
1. Agents communicate only through structured `AgentTask` envelopes and shared state in PostgreSQL, never through free-form conversation. Envelopes and results are validated with Pydantic (`agents/schemas.py`).
2. Only `agents/orchestrator.py` creates tasks and changes Scan, Finding or AgentTask status, through `agents/state_machine.py`. The LLM only recommends (`next_action`).
3. The LLM never gets a shell. Every tool call goes through `tools/executor.py`, which checks the tool, the agent whitelist and the arguments, and logs a `ToolExecution`, including denied calls. Never add a tool that takes a raw command string.
4. Repository code runs only inside fixed-spec sandbox containers created by `sandbox/`, via `worker-sandbox` and the docker-socket-proxy. Never run it on the host or in `backend`/`worker-core`. Never run `npm install` outside the sandbox.
5. Every task-like record has an ID, a timeout, a retry limit, a status, start/end timestamps and an error record.
6. No agent changes production. The path is always patch → test → human review → PR. `create_branch` and `create_pull_request` require an `Approval(decision=approved)`, and only system code may call them.
7. Only repositories the user owns or is authorized to test (GitHub `admin`/`push` permission check) can be connected or scanned.
8. **Never commit secrets.**
   - Use `.env` (git-ignored) and keep `.env.example` up to date.
   - Never ask Keertana to paste a key or token into the chat. Ask her to put it in `.env` herself.
   - Store discovered secrets redacted.
   - Check staged files for secrets before every commit.

## Code conventions
- **Backend (`backend/`):** Django 5.2, DRF, Celery, Python 3.12.
  - The 8 apps are `projects`, `scans`, `agents`, `findings`, `tools`, `sandbox`, `remediation` and `integrations`.
  - Business logic goes in `services.py` or modules. Views and serializers stay thin.
  - Tests live in each app's `tests/` and run with `pytest`. Lint and format with `ruff`.
- **LLM Gateway:** `backend/vibeshield/llm/`. Agent prompts are versioned files in `backend/agents/prompts/`.
- **Frontend (`frontend/`):** Next.js App Router, TypeScript (strict) and Tailwind. Calls go to `/api/*`, which Next.js proxies to Django, with session cookie and CSRF auth. Data is refreshed by polling.
- **Benchmarks (`benchmarks/<app>/`):** each app has a `README.md` with an "INTENTIONALLY VULNERABLE — local testing only — never deploy" banner, plus `VULNERABILITIES.md` (the ground truth), seed data with two test users, and starts with `npm start` and `docker compose up`.
- Keep code simple and readable. Keep patches minimal and within the five categories.

## Commands
Docker Compose is the only way to run the stack; there is no Makefile (D-010). Docker Desktop must be running.

```powershell
docker compose --profile build-only build sandbox-base   # once: sandbox base image (D-041)
docker compose up -d --build
docker compose exec backend python manage.py migrate
docker compose exec backend pytest                      # everything except Docker tests
docker compose exec worker-sandbox pytest -m sandbox    # real-Docker sandbox tests
docker compose exec backend python manage.py seed_dev_user --github-username <you>
docker compose exec backend python manage.py scan_benchmark orders-idor   # full live scan
docker compose exec backend ruff check .
docker compose exec frontend npm run lint
docker compose restart frontend                          # after frontend edits (no hot reload on Windows)
docker compose exec backend python manage.py scan_benchmark ai-workspace --zero-config   # scan like a real repo
docker compose down
```

_(Update this section as features add commands.)_
