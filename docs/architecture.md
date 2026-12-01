# VibeShield — Architecture

This document turns `VibeShield_Agentic_Security_Workflow.docx` (the source of truth) and the
decisions in `docs/decisions.md` into a buildable design. Section references such as "§6" point
to the design document. Decision references such as "D-007" point to `docs/decisions.md`.

---

## 1. What VibeShield is

VibeShield is an agentic security platform for vibe-coded web applications that the user owns
or is authorized to test (§1). It runs one controlled, closed loop (§2):

```
Repository → Application Mapping → Detection → Investigation → Validation (sandbox)
          → Remediation → Testing → Verification → Human Review → GitHub PR
```

The demo is meant to prove the loop with evidence at every step, not to show a large number of findings (§15):
**Detect → Investigate → Reproduce → Fix → Test → Verify → Human Approval.**

**MVP scope:**
- **Targets:** Next.js/Node web apps from GitHub that start with `npm start`, or with `docker compose up` (D-024).
- **Categories:** broken access control, injection, exposed secrets, authentication weaknesses and vulnerable dependencies.
- **Runtime validation:** access control, injection and auth. Secrets and dependencies are confirmed from static evidence only.

---

## 2. Runtime components (Docker Compose)

| Service | Image / build | Role | Networks |
|---|---|---|---|
| `postgres` | `pgvector/pgvector:pg17` | Shared state, audit trail, embeddings | `core` |
| `redis` | `redis:7` | Celery broker + result backend/cache | `core` |
| `backend` | `backend/` (Python 3.12) | Django + DRF API, Orchestrator entry points | `core` |
| `worker-core` | `backend/` | Celery: `scan_queue`, `analysis_queue`, `investigation_queue`, `remediation_queue`. Runs scanners on files; **never executes repo code** | `core` |
| `worker-sandbox` | `backend/` | Celery: `validation_queue`, `testing_queue`. The **only** service that can reach Docker (via proxy) | `core`, `dockerproxy`, `sandbox_run` |
| `docker-proxy` | `tecnativa/docker-socket-proxy` | Filtered Docker API (containers, images, networks, build). Mounts the socket read-only | `dockerproxy` |
| `frontend` | `frontend/` (Node 24) | Next.js dashboard. Proxies `/api/*` → `backend` (D-006) | `core` |

**Networks:**
- `core`: the internal application network.
- `dockerproxy`: `internal: true`, and contains only `worker-sandbox` and `docker-proxy`.
- `sandbox_run`: `internal: true`. Sandboxed target apps run here (D-015). `worker-sandbox` joins it so that `send_http_request` can reach the target.
- Install/build-phase containers use a separate egress-only bridge that does not include `worker-sandbox`.

**Volumes:**
- `pgdata`
- `workspaces`: per-scan repository clones and patch workspaces, mounted into the workers. Sandbox containers get a copy, never a host path.

**Host LLM/embeddings:** the containers reach Ollama at `http://host.docker.internal:11434` (D-003, D-004).

```
 Browser ──► frontend (Next.js) ──/api/*──► backend (Django/DRF)
                                             │   ▲
                       Orchestrator creates  │   │ reads shared state
                       AgentTask + enqueue   ▼   │
                                   redis (6 queues)
                         ┌───────────────┴────────────────┐
                    worker-core                      worker-sandbox
             (scan/analysis/investigation/       (validation/testing)
                   remediation)                         │
                         │                         docker-proxy ──► Docker
                         ▼                              │
            Tool Executor ─► tools / LLM Gateway   sandbox containers
                         │                         (sandbox_run network)
                         ▼
                   postgres (+pgvector)  ◄── every task, run, tool call, result
```

---

## 3. Django apps and models

All logic lives in `services.py` / module code. Views stay thin.

| App | Models | Main modules |
|---|---|---|
| `projects` | `User` (custom, D-022), `Project`, `Repository` | `services.py` (create project, connect repo) |
| `scans` | `Scan`, `CodeChunk` (D-021) | `services.py` (scan lifecycle), `indexing.py` (chunk + embed) |
| `agents` | `Agent`, `AgentTask`, `AgentRun` | `orchestrator.py`, `state_machine.py`, `schemas.py` (envelope/result), `runtime.py` (agent loop), `definitions/` (one module per agent), `tasks.py` (Celery) |
| `findings` | `Finding`, `Evidence` | `services.py`, `taxonomy.py` (OWASP/CWE mapping) |
| `tools` | `Tool`, `ToolExecution` | `executor.py`, `registry.py`, `permissions.py`, `impl/` (one module per tool group) |
| `sandbox` | `SandboxRun` | `docker_client.py` (fixed spec), `lifecycle.py`, `compose_translate.py` (D-024) |
| `remediation` | `Patch`, `TestRun`, `Approval` | `services.py` (patch versions, approval) |
| `integrations` | `PullRequest` | `github.py` (interface + PAT implementation, D-005) |
| *(project pkg)* `vibeshield/` | — | `settings.py`, `celery.py`, `urls.py`, `llm/` (LLM Gateway, see §9) |

### 3.1 Model sketch (key fields only)

Every "task-like" record (AgentTask, AgentRun, ToolExecution, SandboxRun, TestRun) carries
`status`, `started_at`, `finished_at`, `error` (JSON: code, message, detail) and, where it applies,
`timeout_seconds` (§12, rule 5).

- **User**: Django `AbstractUser` plus `github_username`.
- **Project**: `owner→User`, `name`, `scan_settings` (JSON, validated by a schema; D-016), `created_at`.
- **Repository**: `project` (1:1), `owner`, `name`, `default_branch`, `clone_url`, `authorized_at`, `authorization_evidence` (JSON: GitHub permission check result), `last_scanned_commit`.
- **Scan**: `project`, `repository`, `commit_sha`, `status`, `phase`, `app_map` (JSON, written by the Mapper), `parent_scan` (for Feature 18), `llm_tokens_used`, `created_by`, timestamps, `error`.
- **CodeChunk**: `scan`, `file_path`, `start_line`, `end_line`, `content_hash`, `content`, `embedding vector(768)`.
- **Agent**: `key` (`mapper`, `security_analyzer`, `investigation`, `validation`, `remediation`, `test_verification`), `name`, `system_prompt_version`, `allowed_tools` (M2M→Tool), `enabled`.
- **AgentTask**: the task envelope. `id` (`T-…`), `scan`, `finding` (nullable), `agent` (nullable for system/human tasks), `type`, `queue`, `input` (JSON), `constraints` (JSON), `status`, `attempt`, `max_attempts`, `timeout_seconds`, `depends_on` (M2M self), `result` (JSON, the validated result), timestamps, `error`.
- **AgentRun**: one attempt at executing an AgentTask. `task`, `attempt_no`, `llm_provider`, `llm_model`, `prompt_tokens`, `completion_tokens`, `iterations`, `transcript` (JSON, truncated), `status`, timestamps, `error`.
- **Finding**:
  - Links and classification: `scan`, `category` (enum of the 5), `title`, `description`, `severity` (critical/high/medium/low/info), `confidence` (0–1).
  - Status: `status` (see §6).
  - Location: `file_path`, `start_line`, `end_line`, `route`, `http_method`.
  - Taxonomy and source: `owasp_category` (e.g. `A01:2021`), `cwe_id` (e.g. `CWE-639`), `source` (semgrep/gitleaks/osv/custom/llm), `fingerprint` (for dedup and rescans), timestamps.
- **Evidence**: `finding`, `kind` (code_snippet, scanner_output, http_exchange, sandbox_log, test_output, reasoning), `supports` (for/against/neutral), `content` (JSON), `produced_by` (→AgentTask), `tool_execution` (nullable), `created_at`.
- **Tool**: `name` (unique), `category`, `description`, `args_schema` (JSON Schema, generated from Pydantic), `requires_approval`, `timeout_seconds`, `enabled`.
- **ToolExecution**: `tool`, `agent_task`, `agent_run` (nullable for system calls), `caller` (agent key or `system`), `arguments`, `status` (`denied`/`running`/`succeeded`/`failed`/`timed_out`), `denial_reason`, `output` (truncated JSON), `output_sha256`, `duration_ms`, timestamps, `error`.
- **SandboxRun**: `scan`, `finding`, `agent_task`, `purpose` (validation/regression/tests), `workspace_ref`, `patch` (nullable), `container_ids`, `image`, `limits` (JSON), `network`, `status`, `exit_code`, `logs_excerpt`, `destroyed_at`, timestamps, `error`.
- **Patch**: `finding`, `version` (1, 2, …), `diff`, `files_changed`, `rationale`, `created_by_task`, `status` (proposed/applied/tested_ok/tested_failed/superseded).
- **TestRun**: `finding`, `patch`, `sandbox_run`, `kind` (unit/integration/security_regression), `command`, `passed`, `summary` (JSON: counts, exploit before/after status codes), `output_excerpt`, timestamps.
- **Approval**: `finding`, `patch`, `reviewer→User`, `decision` (approved/rejected), `comment`, `created_at`.
- **PullRequest**: `finding` (or a set of findings), `patch`, `approval` (required, non-null FK), `branch_name`, `number`, `url`, `status`, timestamps, `error`.

---

## 4. Agent communication: task envelope and result

Agents never talk to each other. They share state only through PostgreSQL (§6):

```
Orchestrator → AgentTask (DB) → Celery/Redis queue → Agent Worker → Tool Executor / LLM Gateway
            → AgentTask.result (DB) + Evidence/Finding rows → Orchestrator decides next transition
```

**Task envelope** (Pydantic `TaskEnvelope`, persisted on `AgentTask`):

```json
{
  "task_id": "T-1042",
  "scan_id": "S-88",
  "type": "VALIDATE_FINDING",
  "finding_id": "F-17",
  "agent": "validation_agent",
  "input": { "endpoint": "/api/orders/{id}", "method": "GET" },
  "constraints": { "sandbox_only": true, "max_attempts": 3, "timeout_seconds": 600 }
}
```

**Agent result** (Pydantic `AgentResult`). An invalid result counts as a failed attempt:

```json
{
  "status": "succeeded | failed | inconclusive",
  "evidence": [ { "kind": "http_exchange", "supports": "for", "content": { } } ],
  "tool_calls": [ "TE-551", "TE-552" ],
  "confidence": 0.92,
  "next_action": { "recommendation": "CONFIRM_FINDING", "reason": "User A read User B's order (200)" },
  "output": { }
}
```

`next_action` is **only a recommendation**. The Orchestrator checks it against the state machine
(§6) and the policy (§5) before changing anything (§6, rule 2).

### 4.1 Task types, owners and queues

| Task type | Agent | Queue | LLM? | Purpose |
|---|---|---|---|---|
| `PREPARE_REPOSITORY` | system | `scan_queue` | no | Clone at `commit_sha` into the workspace and build the `CodeChunk` index |
| `MAP_APPLICATION` | mapper | `scan_queue` | light | Framework, routes, auth, DB access, deps, config → `Scan.app_map` |
| `RUN_STATIC_SCANS` | security_analyzer | `analysis_queue` | no | Semgrep + custom rules, gitleaks, osv-scanner → raw results |
| `ANALYZE_FINDINGS` | security_analyzer | `analysis_queue` | yes | Correlate scanner output + app map → `Finding` candidates (severity, confidence, OWASP, CWE) |
| `INVESTIGATE_FINDING` | investigation | `investigation_queue` | yes | Read route/middleware/service/query, run semantic search, record evidence for/against |
| `VALIDATE_FINDING` | validation | `validation_queue` | yes | Start the sandbox, attempt the exploit with test users, record the HTTP exchange |
| `GENERATE_PATCH` | remediation | `remediation_queue` | yes | Minimal patch → `Patch` vN with a diff |
| `RUN_TESTS` | test_verification | `testing_queue` | light | Apply the patch in an isolated workspace, run unit/integration tests, re-run the exploit |
| `RECORD_VERIFICATION` | test_verification | `testing_queue` | no | Record the verdict: fixed only if the exploit fails **and** the tests pass |
| `HUMAN_REVIEW` | human | — (not queued) | no | Gate task in `waiting_approval` (D-023) |
| `CREATE_PULL_REQUEST` | system | `remediation_queue` | no | `create_branch` + push + `create_pull_request`; requires an Approval |

Celery routing is configured once in `vibeshield/celery.py`. Every Celery task takes only an
`agent_task_id`, and loads the envelope from the database. Each task gets a soft and a hard time
limit derived from `timeout_seconds`.

---

## 5. Orchestrator

The `agents/orchestrator.py` module is the **only** place that creates AgentTasks and changes Scan, Finding or AgentTask
status. It does the following:

1. **Starts a scan:** `PREPARE_REPOSITORY` → `MAP_APPLICATION` → `RUN_STATIC_SCANS` → `ANALYZE_FINDINGS`.
2. **Fans out per finding:** for each candidate, it creates `INVESTIGATE_FINDING` and moves the finding to `investigating`.
3. **Decides on each completed task** using a deterministic policy table (task type × result × finding category → next step). For example:
   - INVESTIGATE succeeded with supporting evidence and a runtime-validatable category → `VALIDATE_FINDING`.
   - The same result for a secrets or dependencies finding → `confirmed` from static evidence.
4. **Handles failures:** retries while `attempt < max_attempts`. Otherwise the task becomes `failed` and the finding becomes `error`.
5. **Enforces gates:** creates `HUMAN_REVIEW` when a finding is `fixed`. It creates `CREATE_PULL_REQUEST` only from the approval service, and only if an `Approval(decision=approved)` exists.
6. **Enforces budgets:** per-scan LLM token budget, remediation attempt limit (D-018) and per-run iteration cap.
7. **Writes an audit entry** for every transition (who, from, to, reason, task id).

All transitions go through `state_machine.transition(obj, to_state, reason, actor)`. It raises an error on
illegal transitions and runs inside a DB transaction with `select_for_update`, so concurrent
workers can't race.

---

## 6. State machines

Defined once in `backend/agents/state_machine.py` and enforced only through the Orchestrator.

### 6.1 AgentTask states

```
            ┌──────────── retry (attempt < max_attempts) ─────────────┐
            ▼                                                         │
 queued ──► running ──► completed                                     │
   │          ├────────► failed ◄──────────────────────────(exhausted)┘
   │          └────────► waiting_approval ──► completed (approved)
   │                          └─────────────► failed   (rejected)
   └──► cancelled ◄── running / waiting_approval   (user abort)
```

| From | Allowed to |
|---|---|
| `queued` | `running`, `cancelled` |
| `running` | `completed`, `failed`, `queued` (retry), `waiting_approval`, `cancelled` |
| `waiting_approval` | `completed`, `failed`, `cancelled` |
| `completed`, `failed`, `cancelled` | — (terminal) |

A timeout is recorded as `failed` with `error.code = "timeout"`, then retried if attempts remain.
Only `HUMAN_REVIEW` tasks enter `waiting_approval` in the MVP.

### 6.2 Scan states

`queued → running → awaiting_review → completed`, with `failed` and `cancelled` reachable from any
non-terminal state. A separate `phase` field (`preparing`, `mapping`, `detecting`, `processing_findings`)
drives the dashboard progress bar. A scan becomes `awaiting_review` when every finding is terminal or
waiting for review, and `completed` when no finding is waiting for review.

### 6.3 Finding states

```
candidate ──► investigating ──► validating ──► confirmed ──► patching ──► testing ──► fixed ──► approved ──► pr_opened
                  │                 │              ▲            ▲            │           │
                  │                 ├► rejected    │            └─(retry,    ├► fix_failed└► patch_rejected
                  ├► rejected       └► unvalidated │              attempts   │
                  └──────── (static-only category: secrets/deps) ─┘   left)──┘
any non-terminal ──► error            fixed / approved / pr_opened ──► regressed   (Feature 18 rescan only)
```

| From | Allowed to | Triggered by |
|---|---|---|
| `candidate` | `investigating`, `rejected` | Orchestrator (dedup/out-of-scope → rejected) |
| `investigating` | `validating`, `confirmed`*, `rejected`, `error` | INVESTIGATE result (*only secrets/deps) |
| `validating` | `confirmed`, `rejected`, `unvalidated`, `error` | VALIDATE result / no test accounts / sandbox failure |
| `confirmed` | `patching` | Orchestrator |
| `patching` | `testing`, `fix_failed`, `error` | GENERATE_PATCH result |
| `testing` | `fixed`, `patching` (new patch version, if attempts remain), `fix_failed`, `error` | RECORD_VERIFICATION |
| `fixed` | `approved`, `patch_rejected`, `regressed` | Human review / rescan |
| `approved` | `pr_opened`, `regressed` | CREATE_PULL_REQUEST success / rescan |
| `pr_opened` | `regressed` | Rescan (Feature 18) |
| `regressed` | `investigating` | New rescan cycle |
| `rejected`, `unvalidated`, `fix_failed`, `patch_rejected`, `error` | — (terminal in the MVP) | |

A failed `CREATE_PULL_REQUEST` leaves the finding in `approved`, and the PR step can be retried.
A secret or dependency finding is "verified fixed" when the secret no longer appears in the
working tree (with a rotation note) or the lockfile no longer resolves to a vulnerable version. In
both cases this is checked by re-running the scanner on the patched workspace.

---

## 7. Tool Executor and tools

### 7.1 Execution pipeline (`tools/executor.py`)

```
execute(agent_task, agent_key, tool_name, raw_args)
  1. look up Tool in registry; must exist and be enabled          → else DENIED
  2. agent_key must have the tool in its whitelist                → else DENIED
  3. validate raw_args with the tool's Pydantic schema            → else DENIED
  4. tool-specific guards (path inside workspace, target = this
     sandbox, size limits, …)                                     → else DENIED
  5. requires_approval → matching Approval(decision=approved)     → else DENIED
  6. create ToolExecution(running); run with timeout
  7. store truncated output + sha256, status, duration, error
```

Every call is logged, **including denied ones** (Feature 14). Tools are plain Python functions. None of
them takes a free-form command string, and no tool runs a shell.

### 7.2 Tools and per-agent whitelist

Legend: M = mapper, SA = security_analyzer, I = investigation, V = validation, R = remediation, T = test_verification, S = system (Orchestrator code only, never an LLM agent).

| Group | Tool | Allowed | Key argument guards |
|---|---|---|---|
| Repository | `list_files` | M SA I R T | path resolves inside the scan workspace; no symlink escape |
| | `read_file` | M SA I R T | same; max size; line-range |
| | `search_code` | M SA I R | `mode: text|semantic` (D-025); max results |
| | `inspect_git_diff` | M I S | refs must be commits of this repository |
| Application | `detect_framework` | M | — |
| | `discover_routes` | M | — |
| | `inspect_dependencies` | M SA | lockfile only, never installs |
| | `inspect_config` | M SA | known config files only; secret values masked in output |
| Security | `run_semgrep` | SA | fixed rule packs + `backend/tools/rules/` custom rules; no user flags |
| | `run_secret_scan` | SA | gitleaks, fixed config; findings stored with secrets **redacted** |
| | `run_dependency_scan` | SA | osv-scanner on lockfiles |
| Runtime | `start_sandbox` | V T | fixed spec (§8); only the scan's workspace / patch workspace |
| | `send_http_request` | V T | host must be the current SandboxRun's container; method whitelist; body/response size caps; timeout |
| | `read_sandbox_logs` | V T | only this task's SandboxRun |
| | `stop_sandbox` | V T S | only this task's SandboxRun |
| Testing | `run_unit_tests` | T | runs in sandbox; command from the target's `package.json` scripts |
| | `run_integration_tests` | T | same |
| | `run_security_regression` | T | replays the stored exploit from the finding's validation evidence |
| Remediation | `create_patch` | R | unified diff; only files in the workspace; size cap; must `git apply --check` cleanly |
| | `apply_patch_to_workspace` | T | applies to a fresh **copy** of the workspace, never the original clone |
| | `generate_diff` | R T | — |
| GitHub | `create_branch` | S | requires approval; branch prefix `vibeshield/fix-` |
| | `create_pull_request` | S | **requires an Approval record**; repository must be the connected, authorized one |

---

## 8. Sandbox (`sandbox` app)

The container spec is defined in code and is never influenced by LLM arguments beyond selecting which workspace to run:

- `privileged=false`, `cap_drop=["ALL"]`, `security_opt=["no-new-privileges"]`, non-root user.
- Limits: 1 CPU, 1 GB memory, 256 PIDs, tmpfs `/tmp`. Defaults are adjustable in settings, not per call.
- **Build/install phase:** `npm ci` (or `npm install` if there is no lockfile) in a container on an egress-only network, with a 5-minute limit.
- **Run phase:** `npm start` on the `sandbox_run` internal network, plus a health check on the configured path. The total wall-clock limit is 10 minutes.
- No host bind mounts. The workspace is copied into a per-run Docker volume. No credentials and no VibeShield environment variables are passed in.
- Every container and volume carries the labels `vibeshield.sandbox_run=<id>` and `vibeshield.scan=<id>`.
- `stop_sandbox` runs in a `finally` block. A reaper on `worker-sandbox` startup removes leftovers by label.
- **`compose` mode (D-024):** translated from the target's compose file into allowed-subset containers. This is implemented after `npm` mode.

---

## 9. LLM Gateway (`vibeshield/llm/`)

```python
class LLMProvider(Protocol):
    def complete(self, *, messages, tools, response_schema, model, max_tokens) -> LLMResponse: ...

class EmbeddingProvider(Protocol):
    def embed(self, texts: list[str]) -> list[list[float]]: ...
```

- **Chat providers:**
  - `mock`: scripted responses keyed by agent and task type. Used by all tests.
  - `ollama`: for development.
  - `anthropic`: for the demo and the benchmark.
- **Embedding providers:** `ollama` (`nomic-embed-text`) and `fake` (deterministic hash-based vectors).
- **Selection:** `LLM_PROVIDER`, `LLM_MODEL`, `EMBEDDING_PROVIDER`. Tests force `mock`/`fake` through settings.
- **Behaviour:** the gateway counts tokens per AgentRun, enforces the scan budget, retries transient provider errors with backoff and returns structured tool-call requests. It **never executes tools itself**. The agent runtime passes each tool-call request to the Tool Executor.
- **Prompts:** versioned files under `backend/agents/prompts/` (`<agent>.v1.md`). Repository content is wrapped in clearly delimited untrusted-data blocks (D-019).

**Agent runtime loop** (`agents/runtime.py`):

```
build context → LLM → tool calls → Tool Executor → repeat
```

The loop is limited to 8 iterations. It then parses `AgentResult` and stores the AgentRun.

---

## 10. API (DRF)

| Method & path | Purpose |
|---|---|
| `GET /api/health/` | Liveness (DB + Redis) |
| `GET /api/auth/csrf/`, `POST /api/auth/signup/`, `POST /api/auth/login/`, `POST /api/auth/logout/`, `GET /api/auth/me/` | Session auth (D-006) |
| `GET/POST /api/projects/`, `GET/PATCH /api/projects/{id}/` | Projects + scan settings (owner only) |
| `POST /api/projects/{id}/repository/` | Connect a GitHub repo; runs the authorization check (D-005) |
| `GET/POST /api/scans/` | List/create scans (`{project_id}`) → Scan + `PREPARE_REPOSITORY` |
| `GET /api/scans/{id}/`, `POST /api/scans/{id}/cancel/` | Scan detail/progress, cancel |
| `GET /api/scans/{id}/tasks/` | AgentTasks + AgentRuns (agent activity) |
| `GET /api/scans/{id}/findings/`, `GET /api/findings/{id}/` | Findings; detail includes evidence, sandbox runs, patches, test runs, approvals, PR |
| `GET /api/scans/{id}/audit/` | Tool executions + transitions timeline |
| `GET /api/patches/{id}/` | Patch + diff |
| `POST /api/findings/{id}/review/` | `{decision: approve|reject, comment}` → Approval; on approval, enqueue `CREATE_PULL_REQUEST` |
| `GET /api/scans/{id}/report/?format=html|pdf` | Feature 17 |

Every object endpoint is filtered to `request.user`'s projects. Other users' objects return 404.

---

## 11. Frontend (Next.js, App Router, TypeScript, Tailwind)

The pages are added alongside the backend features they display:

- `/login`, `/signup`
- `/projects`, `/projects/[id]` (repo connection, settings, scan history)
- `/scans/[id]` (phase progress, findings table, agent activity)
- `/findings/[id]` (evidence, exploit request/response before and after, diff, tests, **Approve/Reject**, PR link)
- `/scans/[id]/report`

Data is refreshed by polling every 3 s while a scan is active (Feature 15). WebSockets are a stretch goal.

---

## 12. Testing and quality

- **Backend:**
  - Tools: `pytest` + `pytest-django`; `ruff` for lint and format.
  - Tests use the mock LLM and the fake embedder, so they never make network calls.
  - Tests that need Docker are marked `@pytest.mark.sandbox` and run separately.
  - Every feature ships tests for its state transitions, permission denials and audit records.
- **Frontend:** ESLint and `tsc --noEmit`. Component tests are added where logic justifies them.
- **Benchmarks (`benchmarks/<app>/`):**
  - `README.md` with an "intentionally vulnerable, local only, never deploy" banner.
  - `VULNERABILITIES.md` as ground truth: category, location, CWE, reproduction, expected fix.
  - Seed data including two test users. Each app starts with `npm start` and `docker compose up`.
- **Definition of done** for a feature: tests and linters pass, `docker compose up` still works, and `docs/progress.md` is updated.

---

## 13. Security rules (summary of non-negotiables)

1. Agents communicate only through task envelopes and shared state in PostgreSQL. Both are schema-validated.
2. Only the Orchestrator moves state and enforces gates. The LLM only recommends.
3. Agents have no shell. Every tool is whitelisted per agent, its arguments are validated and every call is logged.
4. Repository code runs **only** in fixed-spec sandbox containers, which are destroyed after every run.
5. Every task has an ID, timeout, retry limit, status, timestamps and an error record.
6. No agent changes production. `create_pull_request` is impossible without an Approval record.
7. Only repositories the user owns or is authorized to test can be connected (GitHub permission check).
8. Secrets live only in `.env` (git-ignored). `.env.example` is committed. Discovered secrets are stored redacted.

---

## 14. Open items (decide when reached)

- Feature 19 design (D-020), before it is built.
- Feature 20 baselines: the "LLM-only" baseline uses the same model as VibeShield, for fairness. Results are exported as CSV/JSON under `benchmarks/results/`.
- PDF rendering library for Feature 17 (WeasyPrint suggested), to be decided at Feature 17.
- `compose`-mode translation details (D-024).
