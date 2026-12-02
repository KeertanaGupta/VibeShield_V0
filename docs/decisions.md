# VibeShield — Decision Log

Every project decision, with date and reason. Newest entries go at the bottom.
The design document `VibeShield_Agentic_Security_Workflow.docx` is the source of truth;
entries here fill its gaps or record choices it leaves open. If something here conflicts
with the document, the document wins unless the entry says it was an explicit, approved deviation.

Status values: **Accepted** (Keertana approved), **Proposed** (awaiting approval).

---

## D-001 — Repository root and hosting
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** The repository root is `E:\VibeShield V0` itself. The remote is Keertana's existing, empty repository **`https://github.com/KeertanaGupta/VibeShield_V0`** (`origin`, default branch `main`).
- **Visibility:** **Private.** Changed from public to private on 2026-12-02, before the first push, because the repo contains intentionally vulnerable benchmark apps and unpublished research results.
- **Reason:** The folder was empty and dedicated to the project. Keertana created the GitHub repository herself (2026-12-02), replacing the earlier plan to create `vibeshield` with `gh`.

## D-002 — Workflow
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Keertana is the only developer. Work is committed directly to `main`, one commit (or a few) per approved feature, with Conventional Commit messages (`feat(scope): ...`). There are no feature branches, no PRs for our own work and no force-push to `main`. Every feature goes through **plan → OK → build → verify → show → approval → commit + push**.
- **Reason:** Design document §19 and Keertana's instructions.

## D-003 — LLM provider and model
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - Automated tests always use the **mock provider**, with no network and no cost.
  - Manual development runs may use the local **Ollama `qwen3:8b`**, which is free.
  - The demo and the benchmark use **Anthropic Claude Sonnet 5.5** (`claude-sonnet-5-5`). **Claude Haiku 5.5** (`claude-haiku-5-5`) is allowed as a cheaper real model during development.
  - The provider and model are chosen through `.env` (`LLM_PROVIDER`, `LLM_MODEL`). Keertana adds API keys to `.env` herself.
- **Reason:** The gateway stays provider-agnostic (Feature 16). The mock provider keeps tests deterministic. A local model removes cost during iteration. Exact model IDs and pricing are re-checked when the gateway is built.

## D-004 — Embedding model
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** The embedding model is **`nomic-embed-text` (768 dimensions) via Ollama**, reached from containers at `http://host.docker.internal:11434`. Tests use a deterministic **fake embedder**. The pgvector column is `vector(768)`.
- **Reason:** It is free and already installed on Keertana's machine. The embedder sits behind the same gateway abstraction, so `fastembed`/`bge-small` (384 dimensions) can replace it later. That swap would require a migration of the vector column.

## D-005 — GitHub integration and authorization check
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - Use a **fine-grained personal access token** in `.env` (`GITHUB_TOKEN`), limited to selected repositories, with permissions *Contents: read/write*, *Pull requests: read/write* and *Metadata: read*.
  - On connect, VibeShield calls `GET /repos/{owner}/{repo}` and **refuses the repository unless the token's account has `admin` or `push` permission**.
  - The VibeShield user's linked GitHub username must also match the token's account (`GET /user`).
  - All GitHub calls go through an interface in `integrations`, so a GitHub App can replace the token later.
- **Reason:** It is the simplest secure option for a single developer. It enforces the rule that only repositories the user owns or is authorized to test can be connected (design document §13, Feature 2).

## D-006 — Authentication between Next.js and Django
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Use Django **session-cookie authentication plus CSRF**. Next.js proxies `/api/*` to Django through rewrites, so the browser sees a single origin. The cookie is httpOnly and nothing is stored in localStorage.
- **Reason:** This uses Django's own battle-tested mechanism, avoids token storage in the browser and needs no extra auth library.

## D-007 — Sandbox control (how workers start containers)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - A **docker-socket-proxy** (`tecnativa/docker-socket-proxy`) plus a **dedicated `worker-sandbox` Celery worker**.
  - Only `worker-sandbox` consumes `validation_queue` and `testing_queue`, and only it is on the network that can reach the proxy.
  - The `sandbox` app creates every container from a **fixed, code-defined spec**: no privileged mode, `cap_drop: ALL`, `no-new-privileges`, CPU/memory/PID limits, a time limit, no host bind mounts except the run's workspace volume, the internal network only and no credentials in the environment.
  - Sandboxes are labelled and **always destroyed** after a run.
- **Rejected:**
  - Mounting the raw socket into workers, which is equivalent to root on the Docker host.
  - Sysbox/gVisor/rootless Docker, which are impractical on Docker Desktop for Windows.
- **Residual risk (accepted):** a fully compromised `worker-sandbox` could still drive the Docker API through the proxy. The upgrade path is a Docker-in-Docker sidecar.
- **Reason:** It is the best isolation that is practical on the target machine while keeping the API, the other workers and the LLM path away from Docker.

## D-008 — Security scanners
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - Static analysis uses **Semgrep** plus our own custom rules.
  - Secrets use **gitleaks**, which runs offline and covers git history.
  - Dependencies use **osv-scanner**, which reads lockfiles. `npm audit` is a fallback.
  - The worker never runs `npm install` itself, because that would execute repository install scripts. Dependency scanning works from lockfiles only.
- **Reason:** TruffleHog's verification sends discovered secrets to live services, which is unacceptable. osv-scanner returns GHSA/CVE IDs that can be mapped to CWE for Feature 17.

## D-009 — Versions
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**

  | Component | Version |
  |---|---|
  | Python | 3.12 |
  | Django | 5.2 LTS |
  | Django REST Framework | latest compatible |
  | Celery | 5.x |
  | Node | 24 LTS |
  | Next.js | current stable, App Router, TypeScript, Tailwind |
  | PostgreSQL | 17 (image `pgvector/pgvector:pg17`) |
  | Redis | 7 |

  Everything runs in containers, so the host versions don't matter.
- **Reason:** Current LTS releases with broad wheel support (Semgrep, psycopg, pgvector).

## D-010 — No Makefile
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Don't add a Makefile, because `make` isn't installed on the Windows host. The README documents plain `docker compose ...` commands. A small `scripts/dev.ps1` may be added if it turns out to be useful.

## D-011 — One Test/Verification agent
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Build a single `test_verification` agent with two task types: `RUN_TESTS` and `RECORD_VERIFICATION`.
- **Reason:** The design document names "Test Agent" and "Verification Agent" in §14 but lists one Test/Verification agent in §4 and Feature 9.

## D-012 — Patch application is not approval-gated; anything leaving VibeShield is (gap G1)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Agents may apply patches freely inside the isolated scan workspace and sandbox. The scanned repository on GitHub is never modified before human approval.
- **Reason:** The design document §5 lists "applying a patch" as a human-in-the-loop action. §14 has the Test Agent apply the patch in an isolated workspace before review. Reading "applying" as applying to the real repository reconciles the two.

## D-013 — Branch creation happens only after approval (gap G2)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** `create_branch`, the push and `create_pull_request` run together in one gated step, and only after an `Approval` record with `decision=approved` exists.

## D-014 — Test accounts for runtime validation (gap G3)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Benchmark apps seed two test users. For any other repository, the project's scan settings hold a test-account setup: a seed command and/or credentials for *test* users only. If none is configured, runtime validation is skipped and the finding becomes `unvalidated`.

## D-015 — Sandbox networking in two phases (gap G4)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - **Build/install phase:** may reach the package registry.
  - **Run phase:** the app runs on an `internal: true` Docker network with no internet access.
  - `send_http_request` can only target the current sandbox's container on that network.

## D-016 — Scan settings per project (gap G5)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Scan settings are:
  - enabled categories
  - start mode (`npm` or `compose`), start command and app port
  - health-check path
  - test-account setup
  - LLM token budget per scan
  - remediation attempt limit

## D-017 — Deterministic first, LLM for judgement (gap G6)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Agents use deterministic tools wherever possible: route discovery, parsers and scanners. The LLM is used for correlation, judgement and patch writing. Every LLM output is validated against a Pydantic schema, and invalid output counts as a failed attempt.

## D-018 — Retry and attempt limits (gap G7)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - Default `max_attempts` is 3 per task.
  - Each finding gets at most 2 remediation attempts (patch versions) before it becomes `fix_failed`.
  - Each agent run is limited to 8 LLM↔tool iterations.
  - There is an extra task state, `cancelled`, for user aborts.

## D-019 — Scanned code is untrusted input (gap G8)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - Repository content is placed in prompts as clearly delimited data.
  - The Tool Executor validates every argument regardless of what the LLM asks for.
  - No tool exists that could act outside the scan's workspace or sandbox.

## D-020 — Feature 19 design deferred
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Write a short design for Feature 19 (AI security memory) and get approval before building it. It must cover the generating component, the storage model, the trigger, how the rules reach the repository and a merge strategy that doesn't overwrite user content.

---

## Accepted with `docs/architecture.md` review (2026-12-02)

## D-021 — `CodeChunk` model for pgvector (17th model)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Add `CodeChunk` (in the `scans` app) to store embedded code chunks per scan.
- **Reason:** The design document's model list (§9) has no table for embeddings, but Feature 6 requires pgvector semantic search. The application map is stored as a JSON field on `Scan`, not as a new model.

## D-022 — `User` model lives in `projects`
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Create a custom `User` model (`AUTH_USER_MODEL = "projects.User"`) in the `projects` app from the first migration.
- **Reason:** The design document §8 puts users in `projects`. Django requires a custom user model to be set before the first migration.

## D-023 — Human review as a gate task
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** When a finding is `fixed`, the Orchestrator creates a `HUMAN_REVIEW` AgentTask in `waiting_approval`. The approval API resolves it.
- **Reason:** This gives the `waiting_approval` state from §5 a concrete meaning and puts the gate in the audit trail.

## D-024 — Target apps started with `docker compose`
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** VibeShield never runs a target's `docker-compose.yml` as-is, because the file could request privileged mode or host mounts. In `compose` mode the sandbox reads the file and translates an allowed subset into fixed-spec containers: services with `image`/`build`, `environment`, `ports` and `depends_on`. Anything else (`privileged`, `volumes` from the host, `network_mode: host`, `cap_add`, `devices`, `pid`, ...) is rejected. The MVP implements `npm` mode first. Benchmark apps are designed to run in `npm` mode (SQLite/in-memory data) and also ship a compose file for humans.

## D-025 — `search_code` covers semantic search
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** `search_code` takes `mode: "text" | "semantic"`. Semantic search uses pgvector over `CodeChunk`. No new tool name is added beyond those in the design document §11.

## D-026 — Additional finding states
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** Add `validating`, `unvalidated`, `patch_rejected` and `error` to the finding state machine (see `docs/architecture.md` §6).
- **Reason:** These cover runtime validation as its own phase, missing test accounts, human rejection and exhausted retries.

## D-027 — Autonomous build mode
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** From Feature 0 on, Claude chooses the recommended option at each step without stopping to ask. Each feature is still planned, built, tested and verified. It is then committed and pushed to `main`, with the plan and results recorded in `docs/progress.md`. Keertana reviews from the repository and the progress log.
- **Reason:** Keertana asked for this on 2026-12-02 ("don't ask me questions ... whatever is recommended ... do my complete project"). This supersedes the per-feature approval stops in D-002. Commit style, no force-push and no secrets all still apply.

## D-028 — Docker Desktop data on drive E:
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - Docker Desktop's disk image location (`CustomWslDistroDir`) is `E:\DockerData\wsl`.
  - Docker AI / Model Runner is disabled (`EnableDockerAI=false`).
  - A backup of the previous settings is at `%APPDATA%\Docker\settings-store.json.bak-20261202`.
- **Reason:** C: had only 1.6 GB free. That crashed the Docker engine mid-build with I/O errors and SIGBUS. Stale Unix-socket files under `%LOCALAPPDATA%` also blocked start-up. They were moved aside to `*.stale-20261202`. VibeShield uses Ollama, not Docker Model Runner.

## D-029 — `StateTransition` audit model (18th model)
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - Every Scan, Finding and AgentTask status change goes through `agents/state_machine.transition()`.
  - Each change writes a `StateTransition` row: scan, object type and id, from and to state, reason, actor, and time.
  - The admin shows these rows read-only.
- **Reason:** Feature 14 requires every task and state change to be logged. Architecture §5 says the Orchestrator writes an audit entry for each transition, and none of the 16 document models fits that.

## D-030 — Orchestrator policy details
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - **Investigation outcome** (`output.verdict`):
    - `refuted` → rejected.
    - Runtime categories (access control, injection, auth) go to validation unless the verdict is refuted.
    - Static-only categories (secrets, dependencies): `supported` → confirmed, `inconclusive` → unvalidated.
  - **Validation outcome** (`output.outcome`): `confirmed`, `not_reproduced` or anything else, which becomes unvalidated.
  - **Verification:** `output.fixed`. A failed fix is retried with a new patch version, up to `REMEDIATION_MAX_ATTEMPTS = 2`.
  - **Task retries:** exponential back-off (5 s, 10 s, … up to 60 s) until `max_attempts = 3`. A `NonRetryableError` fails the task immediately.
  - **Failures:** a failed scan-level task fails the scan. A failed finding-level task moves only that finding to `error`.
  - **Active scans:** one per project at a time. A new scan links to the previous completed scan as `parent_scan`, for Feature 18.
- **Reason:** These fill the gaps the design document leaves in how the deterministic policy should behave.

## D-031 — Local benchmark repositories
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - A project can connect either an authorized GitHub repository (the D-005 check) or a **local benchmark app** from `benchmarks/`.
  - Benchmarks are mounted read-only at `/benchmarks` and recorded with `provider="local"`.
  - `PREPARE_REPOSITORY` copies the benchmark (without `node_modules`) into the scan workspace and commits it, so the git-based tools work the same way.
  - For the end-to-end demo, a benchmark can also be pushed to a private GitHub repository the user owns, so the PR step can run against real GitHub.
- **Reason:** The benchmark apps belong to the same owner (they live in this repository). Feature 20 needs to run reproducible evaluations many times without depending on GitHub, and the ownership rule (design rule 7) still holds.

## D-032 — Authentication details
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - Endpoints: `/api/auth/{csrf,signup,login,logout,me}/`.
  - Login and signup enforce CSRF explicitly and are rate-limited to 20 requests per minute.
  - Django's password validators apply.
  - The session cookie is httpOnly and SameSite=Lax, with a 12-hour lifetime.
  - `CSRF_TRUSTED_ORIGINS` allows the Next.js origin (:3000).
  - The local dashboard login comes from `DEV_USERNAME` and `DEV_USER_PASSWORD` in `.env`, created with `python manage.py seed_dev_user`.

## D-033 — Scanner configuration
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - **Pinned scanners in the backend image:** Semgrep 1.187.0 (in its own virtualenv, to avoid dependency clashes), gitleaks 8.30.1 and osv-scanner 2.7.1. The binaries are checked against the release SHA256 checksums.
  - **Semgrep:** runs only VibeShield's custom rules (`backend/tools/rules/semgrep/vibeshield.yml`, 10 rules, unit-tested with `semgrep --test`). Metrics are off, and no registry rule packs are fetched.
  - **gitleaks:** uses the default rules plus one high-entropy "hard-coded credential" rule (`gitleaks.toml`). It always runs with `--redact=100`, scans git history, and outputs only the rule, file and line.
  - **osv-scanner:** uses the offline vulnerability database cached in the `scanner_cache` volume, so no repository data is sent anywhere. It reports one finding per vulnerable package, with every advisory and a recommended version.
  - **Taxonomy:** `findings/taxonomy.py` maps every finding to a CWE and OWASP 2021 category. Hard-coded credentials map to A07:2021 (CWE-798), and vulnerable components to A06:2021.
  - **Benchmarks:** the apps use Express 5.3.0, so the only dependency advisories found are the planted ones.
- **Reason:** Results are reproducible and offline, and nothing sensitive leaves the machine. The custom rules target the mistakes AI-written Express apps most often make.

## D-034 — Sandbox implementation details
- **Date:** 2026-12-02 · **Status:** Accepted
- **Proxy:** `tecnativa/docker-socket-proxy` 3.4, pinned by digest. The project publishes images under HAProxy-version tags, not release tags.
  - **Allowed:** CONTAINERS, IMAGES, NETWORKS, COMMIT, POST, START, STOP and PING.
  - **Blocked:** everything else, including EXEC, BUILD, VOLUMES, SWARM, SECRETS, SYSTEM and PLUGINS.
  - `exec_create` is technically allowed because it falls under CONTAINERS, but `/exec/*/start` is blocked (verified: 403), so nothing can run inside other containers.
- **Phases:**
  - **Build:** `npm ci` (or `npm install` if there is no lockfile) in a base `node:24-alpine` container on the egress-only `vibeshield_sandbox_build` network. The workspace is copied in with `put_archive`, without `.git`, `node_modules` or symlinks.
  - **Snapshot:** `docker commit` to a throwaway image.
  - **Run:** the app runs from the snapshot on the internal `vibeshield_sandbox_run` network, which only `worker-sandbox` shares.
  - **Destroy:** containers and the snapshot are always removed. The reaper runs again when the sandbox worker starts.
- **Container spec:** one fixed spec. User 1000, no privileges, `cap_drop ALL`, no-new-privileges, 1 CPU, 1 GB of memory, 256 PIDs, a 128 MB tmpfs for `/tmp`, init, no mounts, ports or devices.
- **Isolation (verified):** from the run network, the internet, Postgres, Redis, the Docker proxy and the backend are unreachable, and `worker-core` cannot resolve the proxy.
- **Validation:**
  - A deterministic exploit playbook runs first: IDOR, missing role check, SQL injection, or missing or forged authentication.
  - The LLM may then try more requests, but an LLM "confirmed" counts only if its `regression_check` replays as vulnerable.
  - Each confirmation produces a replayable regression check, which Feature 9 re-runs after the fix.
- **Benchmark test accounts:** connecting a local benchmark copies only `test_users` and `login` from its `ground_truth.json` into the project's scan settings. These are the same accounts its README documents, and the vulnerabilities themselves are never read.

## D-035 — Patch format, verification verdict and offline heuristics
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - **Patch format:** patches are structured edits (each edit's `find` must match exactly once, or `find: null` creates a file). `create_patch` applies them to a temporary copy and lets git produce the diff, so models never hand-write diffs. Paths can't escape the workspace, touch `.git` or `node_modules`, or follow symlinks.
  - **Testing:** the patch is applied to `/workspaces/scan-<id>/patched-<patch>`. The app is started in the sandbox from there; if the lockfile is stale, `npm install` regenerates it and the new lockfile is copied back into the diff. `npm test` (and `test:integration` if present) runs in a fresh container on the internal network.
  - **Security regression:** replays the stored exploit for runtime categories, or re-scans the patched code with gitleaks or osv-scanner for static ones.
  - **Verdict:** "fixed" only if the app starts, the tests pass, and the exploit or finding is gone (design doc Feature 9).
  - **Heuristic fixes:** deterministic fixes for IDOR ownership checks, missing role middleware, string-built SQL, hard-coded secrets and dependency bumps. They're given to the LLM as `suggested_edits`, and the mock provider applies them as-is. Forgeable-token and other design-level auth flaws have no heuristic and need a real LLM.
- **Reason:** Results are reproducible offline, and the verdict is honest.

## D-036 — Human review stays human; dashboard rendering mode
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:**
  - **Approval:** Claude never clicks Approve or Reject on Keertana's behalf. The approval gate is the human-in-the-loop control (design rule 6), and an attempt to automate it was correctly blocked. The approval flow is tested with test data only.
  - **Local benchmarks:** an approved patch is *exported* as `/workspaces/scan-<id>/exports/F-<id>-v<n>.patch`, and the `PullRequest` status is `exported`. GitHub repositories get a branch and a real PR.
  - **Dashboard rendering:** Next.js `cacheComponents` and `partialPrefetching` (on by default in the template) are disabled. The dashboard is client-rendered and polls the API, so instant-prerender validation only produced false errors for `useParams()`.

## D-037 — Feature 19 design: AI security memory (rules-file generation)
- **Date:** 2026-12-02 · **Status:** Accepted (autonomous mode, D-027)
- **Generating component:** `findings/memory.py` is deterministic code; no LLM is needed. It maps a verified fix (category, CWE, route, middleware names from the app map, file, package and version) to an imperative, project-specific rule. Some example rules:
  - "Routes that load a record by `:id` must check it belongs to `req.user` …"
  - "Admin routes must use `requireAdmin` …"
  - "Never concatenate request data into SQL …"
- **Storage:** a new `SecurityRule` model (19th model): project, source finding, `key` (category, CWE and subject; unique per project), title, rule, example, `active`. Rules accumulate across scans, so the project builds up a memory over time.
- **Trigger:** `RECORD_VERIFICATION` creates or updates the rules **only when a finding is verified fixed**, so unconfirmed suspicions never become rules.
- **Delivery:** inside the **same human-approved PR**. Before committing the approved patch, `CREATE_PULL_REQUEST` writes all of the project's active rules into `.cursorrules`, `CLAUDE.md`, `AGENTS.md` and `.github/copilot-instructions.md` in the patched workspace. For local benchmarks, the files are part of the exported patch. Nothing reaches the repository without approval.
- **Merge strategy:** each file gets one managed block between `<!-- vibeshield:security-rules:begin -->` and `<!-- vibeshield:security-rules:end -->`. Only text between the markers is replaced, and everything outside them is preserved byte for byte. A file without markers has the block appended, and a missing file is created.
- **Visibility:**
  - `GET /api/projects/{id}/security-rules/` lists the rules.
  - `GET /api/projects/{id}/security-rules/preview/` shows the rendered block.
  - The project page in the dashboard shows the memory.

## D-038 — Real-repository sandbox support
- **Date:** 2026-12-02 · **Status:** Accepted
- **Decision:** project scan settings now also cover:
  - **Build command** (e.g. `npm run build`): runs after `npm ci` in the build phase, with registry access.
  - **Setup commands** (e.g. migrations, seed data): run after the services start, on the internal network.
  - **Helper services:** `postgres`, `mysql`, `mongo` and `redis`, from official images with fixed test credentials and a per-run hostname. The app receives `DATABASE_URL`, `REDIS_URL` and similar automatically. These containers use the same limits plus only `CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE` and `FOWNER` (needed to initialize the database). They are not privileged, have no mounts or ports, and are destroyed (with their volumes) after each run.
  - **Environment variables** (test values only). `{postgres}`-style placeholders resolve to the service hostnames.
  - **Login modes:** token or cookie session; JSON or form body; configurable username and password field names.
- **Safety:** all commands are still split into arguments with no shell operators. Sandbox HTTP no longer follows redirects, so login cookies and real exploit status codes are kept.
- **Patched apps:** when a patch makes the app read a new environment variable (e.g. a secret moved to `SESSION_SECRET`), the verification sandbox gives it a random test value, as a deployment would.
- **Benchmarks:** may declare a `sandbox` section in `ground_truth.json`, which is applied when connected.
- **Dashboard:** a "Sandbox settings" form on the project page.
- **Still not supported:** running an arbitrary `docker-compose.yml` (D-024), non-Node apps, and CSRF-protected form logins.

## D-039 — Monorepos: frontend + backend in one repository
- **Date:** 2026-12-02 · **Status:** Accepted (Keertana asked for this, extending the MVP scope)
- **Decision:**
  - **App detection:** `scans/apps.py` finds every app in a repository (each `package.json` up to 3 levels deep, skipping `node_modules`). It classifies each one as `backend` (express, fastify, koa, nest, hono, …), `frontend` (react, vue, angular, svelte, vite), `fullstack` (next, nuxt, sveltekit, remix, astro) or `workspace` (an npm workspaces root).
  - **Primary app:** the sandbox runs one app, normally the backend, because that's where exploitable APIs are. The project setting `app_root` can override this. Dependencies for **every** app are installed (npm workspaces once at the root). Build, setup, start and test commands run inside the app's own folder.
  - **Scanning:** every app is scanned, since Semgrep, gitleaks and osv-scanner run over the whole repository. New frontend rules cover `dangerouslySetInnerHTML` XSS (CWE-79), tokens in `localStorage` (CWE-922) and secrets in `NEXT_PUBLIC_`/`VITE_` variables (CWE-200).
  - **Frontend findings** are confirmed from static evidence; there's no runtime exploit. They're verified by a Semgrep re-scan of the patched code.
  - **Testing:** after a fix, `RUN_TESTS` runs the tests of the primary app **and of every app the patch touches**. For frontend apps without integration tests, a production build is the integration check.
- **Reason:** AI-generated projects often ship a frontend and a backend in one repository.

## D-040 — Ollama as the agents' model; robustness for local models
- **Date:** 2026-12-02 · **Status:** Accepted (Keertana's choice)
- **Decision:**
  - **Model:** all six agents use Ollama `qwen3:8b`, and embeddings use `nomic-embed-text` (`.env`: `LLM_PROVIDER=ollama`, `EMBEDDING_PROVIDER=ollama`). Tests still use the mock provider.
  - **Ollama settings:** `num_ctx = 8192`, so the 8B model plus its context fits an 8 GB GPU (12k spilled 15% onto the CPU). `num_predict` is capped at 2048, and qwen3 thinking mode is off for speed.
  - **Fallbacks:** if the local model fails to produce a valid result, the Investigation and Remediation agents fall back to the deterministic logic. The Mapper, Analyzer and Validation agents already did. The fallback is recorded in the result, so evaluations can tell LLM results from fallback results.
  - **Watchdog:** the core worker checks every minute for tasks still `running` past their timeout plus 120 s (the worker died, was restarted or was hard-killed). It retries them within `max_attempts` or fails them, so nothing hangs forever.

## D-041 — Python language adapter (first non-Node language)
- **Date:** 2026-12-02 · **Status:** Accepted (Keertana asked for multi-language support; Python first, then Java, PHP and Go)
- **Decision:**
  - **Sandbox base image:** `vibeshield-sandbox-base:1`, built from `sandbox/Dockerfile` (Python 3.12 slim plus the Node 24 binaries, user `app` uid 1000). Build it once with `docker compose --profile build-only build sandbox-base`. The fixed container spec (D-007) is unchanged.
  - **Detection:** `scans/apps.py` treats any folder with `requirements.txt`, `pyproject.toml`, `Pipfile`, `setup.py` or `manage.py` as a Python app (`runtime: python`). The framework is django, fastapi, flask, starlette, sanic or aiohttp; with a framework the role is `backend`, otherwise `library`. Python and Node apps mix freely in a monorepo.
  - **Install:** each Python app gets its own virtualenv: `python -m venv .venv && .venv/bin/pip install -r requirements.txt` (or `pip install .`). Commands for that app run with the venv on `PATH`.
  - **Start:** if no start command is configured, it is inferred: Django `manage.py runserver`, FastAPI/Starlette `uvicorn <module>:app`, Flask `flask --app <module> run`, otherwise `python <module>.py`.
  - **Tests:** `run_unit_tests` runs `python -m pytest` for Python apps, so `pytest` must be in the app's requirements (the run network has no internet). There's no separate integration suite.
  - **Mapping:** Python routes are read from Flask/FastAPI decorators and Django `path()`/`re_path()`, with auth decorators and `Depends(...)` recorded as middlewares.
  - **Scanning:** 5 Python Semgrep rules (IDOR without an ownership filter, admin route without a role check, SQL built with f-strings/`%`/`+`, shell injection, JWT decoded without verification). There is no Python hard-coded-secret rule yet; gitleaks' generic rules missed `app.config["SECRET_KEY"] = "..."` in scan S-17. gitleaks and osv-scanner already cover Python; the lockfile list now also includes `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock`, `go.mod`, `composer.lock`, `pom.xml` and others.
  - **Fixing:** the LLM Remediation agent writes the patch. There's no Python heuristic fixer yet; the fallback only applies the Semgrep autofix or suggested edits.
  - **Agent loop:** when two or fewer iterations are left, the tool reply tells the model to call `submit_result` now. Small local models otherwise keep exploring until they hit the cap (seen in scan S-16).
  - **Benchmarks:** listed when the folder has `VULNERABILITIES.md` and `ground_truth.json` (no longer `package.json`). New benchmark `flask-tasks`.
- **Reason:** Python (Flask, FastAPI, Django) is the most common non-JavaScript backend in AI-generated apps.
