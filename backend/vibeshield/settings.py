"""Django settings for VibeShield. All configuration comes from environment variables (.env)."""

import os
from pathlib import Path

from vibeshield.queues import CELERY_QUEUES

BASE_DIR = Path(__file__).resolve().parent.parent


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def env_bool(name: str, default: bool = False) -> bool:
    return env(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


SECRET_KEY = env("DJANGO_SECRET_KEY")
DEBUG = env_bool("DJANGO_DEBUG", False)
ALLOWED_HOSTS = [h.strip() for h in env("DJANGO_ALLOWED_HOSTS", "localhost").split(",") if h]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    # VibeShield apps (design doc §8)
    "projects",
    "scans",
    "agents",
    "findings",
    "tools",
    "sandbox",
    "remediation",
    "integrations",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "vibeshield.urls"
WSGI_APPLICATION = "vibeshield.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": env("POSTGRES_DB", "vibeshield"),
        "USER": env("POSTGRES_USER", "vibeshield"),
        "PASSWORD": env("POSTGRES_PASSWORD"),
        "HOST": env("POSTGRES_HOST", "postgres"),
        "PORT": env("POSTGRES_PORT", "5432"),
    }
}

AUTH_USER_MODEL = "projects.User"  # D-022

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --- DRF: session auth + CSRF (D-006) ---
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.SessionAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_THROTTLE_RATES": {"auth": "20/min"},
}

# The browser reaches Django through the Next.js proxy on :3000 (same origin for the user).
CSRF_TRUSTED_ORIGINS = [
    o.strip()
    for o in env("CSRF_TRUSTED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
    if o.strip()
]
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 60 * 60 * 12

# --- Redis / Celery (design doc §12) ---
REDIS_URL = env("REDIS_URL", "redis://redis:6379/0")
CELERY_BROKER_URL = REDIS_URL
CELERY_RESULT_BACKEND = REDIS_URL
CELERY_TASK_QUEUES = CELERY_QUEUES
CELERY_TASK_DEFAULT_QUEUE = "scan_queue"
CELERY_TASK_ROUTES = ("vibeshield.queues.route_task",)
CELERY_TASK_ACKS_LATE = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_ACCEPT_CONTENT = ["json"]

# --- Orchestrator (Feature 11, D-018) ---
ORCHESTRATOR_MAX_ATTEMPTS = 3
TASK_WATCHDOG_GRACE_SECONDS = 120  # running past timeout + grace => the worker died
TASK_WATCHDOG_REQUEUE_SECONDS = 300  # queued this long without starting => re-send
REMEDIATION_MAX_ATTEMPTS = 2

# --- GitHub (D-005) and benchmark apps (D-031) ---
GITHUB_TOKEN = env("GITHUB_TOKEN", "")
# Key for encrypting users' saved GitHub tokens (D-051). Empty = derived from DJANGO_SECRET_KEY.
TOKEN_ENCRYPTION_KEY = env("TOKEN_ENCRYPTION_KEY", "")
BENCHMARKS_ROOT = Path(env("BENCHMARKS_ROOT", "/benchmarks"))
GIT_TIMEOUT_SECONDS = 300

# --- Static scanners (Feature 4, D-008) ---
# Offline vulnerability DB: no repository data leaves the machine; only the public OSV database
# is downloaded (and cached in the scanner_cache volume).
OSV_OFFLINE = env_bool("OSV_OFFLINE", True)
OSV_DB_PATH = Path(env("OSV_DB_PATH", "/var/cache/vibeshield/osv"))
OSV_DOWNLOAD_DB = env_bool("OSV_DOWNLOAD_DB", True)  # refresh the offline DB before scanning

# --- Sandbox (Feature 7, D-007, D-015) ---
SANDBOX_DOCKER_HOST = env("DOCKER_HOST", "tcp://docker-proxy:2375")
# Node 24 + Python 3.12 image built from sandbox/Dockerfile (D-041)
SANDBOX_BASE_IMAGE = env("SANDBOX_BASE_IMAGE", "vibeshield-sandbox-base:2")
SANDBOX_BUILD_NETWORK = "vibeshield_sandbox_build"  # egress for the package registry only
SANDBOX_RUN_NETWORK = "vibeshield_sandbox_run"  # internal: no internet, no core services
SANDBOX_CPUS = 1.0
SANDBOX_MEMORY_MB = 1024
SANDBOX_PIDS = 256
SANDBOX_BUILD_TIMEOUT = 300
SANDBOX_HEALTH_TIMEOUT = 60
SANDBOX_RUN_TIMEOUT = 600
SANDBOX_HTTP_TIMEOUT = 10
SANDBOX_HTTP_MAX_BODY = 20_000

# --- Workspaces: per-scan repository clones (volume shared by backend and workers) ---
WORKSPACES_ROOT = Path(env("WORKSPACES_ROOT", "/workspaces"))

# --- Tool Executor (Feature 12) ---
TOOL_OUTPUT_MAX_BYTES = 64_000  # stored in ToolExecution.output; larger outputs are truncated

# --- LLM Gateway / embeddings (D-003, D-004) — used from Feature 16 on ---
LLM_PROVIDER = env("LLM_PROVIDER", "mock")
LLM_MODEL = env("LLM_MODEL", "")
OLLAMA_BASE_URL = env("OLLAMA_BASE_URL", "http://host.docker.internal:11434")
OLLAMA_NUM_CTX = int(env("OLLAMA_NUM_CTX", "8192"))  # 8B model + 8k context fits an 8 GB GPU
OLLAMA_NUM_PREDICT = int(env("OLLAMA_NUM_PREDICT", "2048"))  # cap a local model's reply length
OLLAMA_THINK = env_bool("OLLAMA_THINK", False)
EMBEDDING_PROVIDER = env("EMBEDDING_PROVIDER", "fake")
EMBEDDING_MODEL = env("EMBEDDING_MODEL", "nomic-embed-text")
EMBEDDING_DIMENSIONS = 768  # pgvector column size; changing it needs a migration
LLM_EFFORT = env("LLM_EFFORT", "medium")  # low | medium | high | xhigh | max (Anthropic)
LLM_REFUSAL_FALLBACK = env_bool("LLM_REFUSAL_FALLBACK", True)  # server-side fallbacks="default"
LLM_MAX_TOKENS = int(env("LLM_MAX_TOKENS", "16000"))
LLM_MAX_RETRIES = 2
LLM_RETRY_BASE_SECONDS = 2.0
LLM_DEFAULT_SCAN_TOKEN_BUDGET = int(env("LLM_DEFAULT_SCAN_TOKEN_BUDGET", "2000000"))
CODE_INDEX_MAX_CHUNKS = int(env("CODE_INDEX_MAX_CHUNKS", "3000"))
AGENT_MAX_ITERATIONS = 8  # LLM <-> tool turns per agent run (D-018)
AGENT_TOOL_RESULT_MAX_CHARS = 30_000  # tool output passed back to the model

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "handlers": {"console": {"class": "logging.StreamHandler"}},
    "root": {"handlers": ["console"], "level": "INFO"},
    "loggers": {
        "weasyprint": {"level": "WARNING"},
        "fontTools": {"level": "WARNING"},
    },
}
