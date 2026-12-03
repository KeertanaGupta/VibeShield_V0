# 3.6 Deployment Requirements (VibeShield)

There are various requirements (hardware, software and services) necessary to successfully deploy
the VibeShield system. They are described below and shown in Figure 3.14.

## 3.6.1 Software Requirements
- **Operating system:** Windows 10/11 with WSL 2, macOS, or Linux (Ubuntu 22.04 LTS or newer).
- **Containerisation & isolation:** Docker Desktop (or Docker Engine) with Docker Compose v2. All services
  run as containers; target applications run only in isolated sandbox containers (no internet, uid 1000,
  1 CPU / 1 GB / 256 processes) created through a Docker socket proxy.
- **Frontend stack:** Next.js 16, React 19, TypeScript and Tailwind CSS (Node.js 24 container).
- **Backend & queue stack:** Python 3.12, Django 5.2, Django REST Framework 3.18, Celery 5.7, Redis 7.
- **Database & vector search:** PostgreSQL 17 with the pgvector extension.
- **Security scanners:** Semgrep, Gitleaks and OSV-Scanner (installed inside the worker containers).
- **External APIs:** GitHub REST API (fine-grained token with Contents and Pull requests read/write, Metadata
  read); OSV vulnerability database; optional LLM provider through the provider-agnostic LLM gateway
  (built-in deterministic agents by default, or Ollama / Claude).
- **Web browsers:** Google Chrome, Mozilla Firefox or Microsoft Edge (current versions).

## 3.6.2 Hardware Requirements
- **Processor:** minimum 4 cores / 8 threads (Intel Core i5 or AMD Ryzen 5, 10th generation or newer) to run
  the containers, PostgreSQL, Redis, the Celery workers and the sandboxes concurrently.
- **Memory (RAM):** 16 GB recommended (8 GB minimum).
- **Storage:** SSD with at least 30 GB free for Docker images, cloned repositories, sandbox images and logs.
- **GPU (optional):** 8 GB VRAM only if a local LLM is used through Ollama.
- **Internet connectivity:** stable connection for GitHub access, vulnerability advisories and installing
  application dependencies during sandbox builds.

## 3.6.3 Ports and Configuration
- Dashboard on `http://localhost:3000`, API on `http://localhost:8000` (both bound to localhost only).
- Secrets and tokens are set in a local `.env` file (never committed); `.env.example` lists every setting.
