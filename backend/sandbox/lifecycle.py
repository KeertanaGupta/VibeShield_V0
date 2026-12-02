"""Docker sandbox lifecycle (Feature 7, D-007, D-015).

Every container is created from ONE code-defined spec (`_spec`): never privileged, all Linux
capabilities dropped, no-new-privileges, CPU/memory/PID limits, unprivileged user, no host
bind mounts, no devices, no published ports, no credentials in the environment. LLM input can
only choose *which workspace* runs — never any container option.

Phases for one SandboxRun:
1. build   — base image + workspace copied in via an archive; `npm ci` with registry access on
             the egress-only build network; the result is committed to a throw-away image.
2. run     — the snapshot starts on the internal `vibeshield_sandbox_run` network (no internet);
             only worker-sandbox shares that network. Health-checked over HTTP.
3. destroy — containers and the snapshot image are always removed (and reaped on start-up).
"""

from __future__ import annotations

import hashlib
import io
import logging
import os
import shlex
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from django.conf import settings
from django.utils import timezone

from sandbox.models import SandboxRun, SandboxStatus

logger = logging.getLogger(__name__)

LABEL = "vibeshield.sandbox"
EXCLUDE_DIRS = {".git", "node_modules", ".next", "dist", "coverage", ".venv", "venv", "__pycache__"}
# Files that decide what gets installed: same files -> the installed image can be reused.
DEPENDENCY_FILES = {
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "poetry.lock",
    "Pipfile",
    "Pipfile.lock",
    "uv.lock",
    "pdm.lock",
    "setup.py",
    "setup.cfg",
}
CACHE_REPO = "vibeshield-sbx-cache"
CACHE_LABEL = "vibeshield.scan_cache"


class SandboxError(Exception):
    pass


def docker_client():
    import docker

    return docker.DockerClient(base_url=settings.SANDBOX_DOCKER_HOST, timeout=120)


def _limits() -> dict:
    return {
        "cpus": settings.SANDBOX_CPUS,
        "memory_mb": settings.SANDBOX_MEMORY_MB,
        "pids": settings.SANDBOX_PIDS,
        "build_timeout": settings.SANDBOX_BUILD_TIMEOUT,
        "run_timeout": settings.SANDBOX_RUN_TIMEOUT,
    }


def _spec(run: SandboxRun, *, network: str, phase: str) -> dict:
    """The only container configuration VibeShield ever uses."""
    memory = f"{settings.SANDBOX_MEMORY_MB}m"
    return {
        "user": "1000:1000",
        "working_dir": "/app",
        "network": network,
        "privileged": False,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "mem_limit": memory,
        "memswap_limit": memory,
        "nano_cpus": int(settings.SANDBOX_CPUS * 1_000_000_000),
        "pids_limit": settings.SANDBOX_PIDS,
        "tmpfs": {"/tmp": "rw,nosuid,nodev,size=128m,mode=1777"},
        "init": True,
        "labels": {
            LABEL: "true",
            "vibeshield.sandbox_run": str(run.pk),
            "vibeshield.scan": str(run.scan_id),
            "vibeshield.phase": phase,
        },
        "environment": {
            "HOME": "/tmp",
            "NPM_CONFIG_UPDATE_NOTIFIER": "false",
            "NPM_CONFIG_FUND": "false",
            "NPM_CONFIG_AUDIT": "false",
        },
        "detach": True,
    }


def _workspace_archive(root: Path) -> bytes:
    """Tar the workspace under app/ (owned by uid 1000), skipping VCS and dependencies."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        app = tarfile.TarInfo("app")
        app.type, app.mode, app.uid, app.gid = tarfile.DIRTYPE, 0o755, 1000, 1000
        tar.addfile(app)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
            rel_dir = Path(dirpath).relative_to(root)
            for name in dirnames:
                info = tarfile.TarInfo(str(Path("app") / rel_dir / name))
                info.type, info.mode, info.uid, info.gid = tarfile.DIRTYPE, 0o755, 1000, 1000
                tar.addfile(info)
            for name in sorted(filenames):
                path = Path(dirpath) / name
                if path.is_symlink():
                    continue  # never follow links out of the workspace
                info = tarfile.TarInfo(str(Path("app") / rel_dir / name))
                info.size, info.mode, info.uid, info.gid = path.stat().st_size, 0o644, 1000, 1000
                with path.open("rb") as fh:
                    tar.addfile(info, fh)
    return buffer.getvalue()


def _ensure_networks(client) -> None:
    existing = {n.name for n in client.networks.list(names=[settings.SANDBOX_BUILD_NETWORK])}
    if settings.SANDBOX_BUILD_NETWORK not in existing:
        client.networks.create(
            settings.SANDBOX_BUILD_NETWORK,
            driver="bridge",
            labels={LABEL: "true"},
            check_duplicate=True,
        )
    if not client.networks.list(names=[settings.SANDBOX_RUN_NETWORK]):
        raise SandboxError(f"internal network {settings.SANDBOX_RUN_NETWORK} is missing")


def _ensure_image(client) -> None:
    import docker

    try:
        client.images.get(settings.SANDBOX_BASE_IMAGE)
    except docker.errors.ImageNotFound:
        if settings.SANDBOX_BASE_IMAGE.startswith("vibeshield-"):
            raise SandboxError(
                "sandbox base image missing: run "
                "`docker compose --profile build-only build sandbox-base`"
            ) from None
        client.images.pull(settings.SANDBOX_BASE_IMAGE)


def _logs(container, tail: int = 200) -> str:
    try:
        return container.logs(tail=tail).decode(errors="replace")
    except Exception:  # container already gone
        return ""


def _http_ready(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=2) as response:  # noqa: S310
            return response.status < 500
    except urllib.error.HTTPError as exc:
        return exc.code < 500
    except Exception:
        return False


# Helper services an app may need (D-038): official images, fixed test credentials, reachable
# only on the internal run network under a per-run hostname.
SERVICE_SPECS: dict[str, dict] = {
    "postgres": {
        "image": "postgres:17-alpine",
        "port": 5432,
        "env": {
            "POSTGRES_USER": "vibeshield",
            "POSTGRES_PASSWORD": "vibeshield",
            "POSTGRES_DB": "app",
        },
    },
    "mysql": {
        "image": "mysql:8.4",
        "port": 3306,
        "env": {
            "MYSQL_ROOT_PASSWORD": "vibeshield",
            "MYSQL_DATABASE": "app",
            "MYSQL_USER": "vibeshield",
            "MYSQL_PASSWORD": "vibeshield",
        },
    },
    "mongo": {"image": "mongo:8", "port": 27017, "env": {}},
    "redis": {"image": "redis:7-alpine", "port": 6379, "env": {}},
}
# Services that run *inside* the app's own containers rather than as a separate container.
# "ollama": an offline stand-in on 127.0.0.1:11434 baked into the base image (D-043).
IN_CONTAINER_SERVICES = {"ollama"}
OLLAMA_STUB = "/usr/local/bin/python3 /opt/vibeshield/ollama_stub.py"
OLLAMA_URL = "http://127.0.0.1:11434"


def with_stubs(argv: list[str], services: list[str]) -> list[str]:
    """Start in-container stand-ins (Ollama) before the real command, in the same container."""
    if "ollama" not in (services or []):
        return argv
    return ["sh", "-c", f'{OLLAMA_STUB} >/dev/null 2>&1 & sleep 1; exec "$@"', "vibeshield", *argv]


# Database images need these to initialise their data directory; still no privileges.
SERVICE_CAPS = ["CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER"]


def service_host(run: SandboxRun, service: str) -> str:
    return f"vs-sbx-{run.pk}-{service}"


def service_env(run: SandboxRun, services: list[str]) -> dict[str, str]:
    """Connection settings the app gets for each helper service (user env can override)."""
    env: dict[str, str] = {}
    for service in services:
        host = service_host(run, service)
        if service == "postgres":
            url = f"postgresql://vibeshield:vibeshield@{host}:5432/app"
            env.setdefault("DATABASE_URL", url)
            env.update(
                {
                    "POSTGRES_URL": url,
                    "PGHOST": host,
                    "PGPORT": "5432",
                    "PGUSER": "vibeshield",
                    "PGPASSWORD": "vibeshield",
                    "PGDATABASE": "app",
                }
            )
        elif service == "mysql":
            url = f"mysql://vibeshield:vibeshield@{host}:3306/app"
            env.setdefault("DATABASE_URL", url)
            env.update({"MYSQL_URL": url, "MYSQL_HOST": host})
        elif service == "mongo":
            env.update(
                {
                    "MONGODB_URI": f"mongodb://{host}:27017/app",
                    "MONGO_URL": f"mongodb://{host}:27017/app",
                }
            )
        elif service == "redis":
            env.update({"REDIS_URL": f"redis://{host}:6379"})
        elif service == "ollama":
            env.update(
                {
                    "OLLAMA_HOST": OLLAMA_URL,
                    "OLLAMA_BASE_URL": OLLAMA_URL,
                    "OLLAMA_URL": OLLAMA_URL,
                    "OLLAMA_API_BASE": OLLAMA_URL,
                }
            )
    return env


def app_env(run: SandboxRun, config: dict) -> dict[str, str]:
    """Environment for build/setup/app containers: services + the owner's test values.

    `{postgres}`, `{mysql}`, `{mongo}`, `{redis}` in a value become that service's hostname.
    """
    env = service_env(run, config.get("services", []))
    hosts = {f"{{{name}}}": service_host(run, name) for name in SERVICE_SPECS}
    for key, value in (config.get("env") or {}).items():
        for token, host in hosts.items():
            value = value.replace(token, host)
        env[key] = value
    return env


def _tcp_ready(host: str, port: int) -> bool:
    import socket

    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def _start_services(client, run: SandboxRun, services: list[str]) -> None:
    import docker

    services = [s for s in services if s not in IN_CONTAINER_SERVICES]
    for service in services:
        spec_def = SERVICE_SPECS[service]
        try:
            client.images.get(spec_def["image"])
        except docker.errors.ImageNotFound:
            client.images.pull(spec_def["image"])
        spec = _spec(run, network=settings.SANDBOX_RUN_NETWORK, phase=f"service-{service}")
        spec.pop("user")  # official images drop privileges themselves
        spec["cap_add"] = SERVICE_CAPS
        spec["environment"] = dict(spec_def["env"])
        host = service_host(run, service)
        container = client.containers.create(spec_def["image"], name=host, hostname=host, **spec)
        run.container_ids = [*run.container_ids, container.id]
        run.save(update_fields=["container_ids"])
        container.start()
    deadline = time.monotonic() + settings.SANDBOX_HEALTH_TIMEOUT
    for service in services:
        host, port = service_host(run, service), SERVICE_SPECS[service]["port"]
        while not _tcp_ready(host, port):
            if time.monotonic() > deadline:
                raise SandboxError(f"{service} did not become ready in time")
            time.sleep(1)
    if services:
        time.sleep(2)  # let the databases finish accepting connections


def with_setup(argv: list[str], config: dict) -> list[str]:
    """Run the setup commands (migrations, seed data) in the app's own container right before
    it starts, so their effect persists even for file databases like SQLite (D-043). Each
    command is re-validated (no shell operators) and quoted; `set -e` stops on a failure."""
    commands = [
        shlex.join(shlex.split(sandbox_command(command)))
        for command in config.get("setup_commands") or []
    ]
    # Steps VibeShield itself builds (argv lists, never owner text), e.g. creating the
    # auto test users through Django's user model (D-046).
    commands += [shlex.join(argv) for argv in config.get("internal_setup") or []]
    if not commands:
        return argv
    script = "set -e; " + "; ".join(commands) + '; exec "$@"'
    return ["sh", "-c", script, "vibeshield-setup", *argv]


def start(run: SandboxRun, workspace: Path, *, config: dict) -> SandboxRun:
    """Build and start the app for `run` (D-007, D-015, D-038); on failure destroy everything.

    `config` is the project's normalized scan settings (start/build/setup commands, services,
    env, port, health path).
    """
    client = docker_client()
    port, health_path = config["app_port"], config["health_path"]
    run.status = SandboxStatus.BUILDING
    run.started_at = timezone.now()
    run.limits = _limits()
    run.image = settings.SANDBOX_BASE_IMAGE
    run.network = settings.SANDBOX_RUN_NETWORK
    run.workspace_ref = str(workspace)
    run.container_ids = []
    run.save()
    try:
        _ensure_networks(client)
        _ensure_image(client)
        env = app_env(run, config)
        apps, app_root = resolve_apps(workspace, config)
        script = install_script(apps, workspace)
        # D-045: dependencies are installed once per scan and set of dependency files; later
        # sandboxes of the scan start from that image and only receive the current source.
        _gc_scan_caches(client)
        cache_tag = f"{CACHE_REPO}:s{run.scan_id}-{dependency_key(workspace, script)}"
        cached = _cached_image(client, cache_tag)
        base_image = cached.id if cached is not None else settings.SANDBOX_BASE_IMAGE
        if cached is not None:
            script = "true"
        run.runtime = {**(run.runtime or {}), "dependency_cache": "hit" if cached else "miss"}
        if config.get("build_command"):
            venv_path = app_path_env(apps, app_root).get("PATH")
            prefix = f"PATH={shlex.quote(venv_path)} " if venv_path else ""
            script += (
                f" && cd {shlex.quote(_container_dir(app_root))}"
                f" && {prefix}{sandbox_command(config['build_command'])}"
            )
        build_spec = _spec(run, network=settings.SANDBOX_BUILD_NETWORK, phase="build")
        build_spec["environment"] = {**build_spec["environment"], **env}
        build = client.containers.create(
            base_image,
            command=["sh", "-c", script],
            name=f"vs-sbx-{run.pk}-build",
            **build_spec,
        )
        run.container_ids = [build.id]
        run.save(update_fields=["container_ids"])
        build.put_archive("/", _workspace_archive(workspace))
        build.start()
        try:
            exit_code = build.wait(timeout=settings.SANDBOX_BUILD_TIMEOUT)["StatusCode"]
        except Exception as exc:
            raise SandboxError(f"dependency install/build timed out: {exc}") from exc
        if exit_code != 0:
            raise SandboxError(f"install/build failed ({exit_code}):\n{_logs(build, 40)}")
        if run.patch_id and cached is None:
            for app in apps:
                _copy_back_lockfile(build, workspace, app["path"])
        if cached is None:
            repository, tag = cache_tag.split(":", 1)
            build.commit(
                repository=repository,
                tag=tag,
                conf={
                    "Labels": {
                        LABEL: "true",
                        CACHE_LABEL: str(run.scan_id),
                        # override the build container's run label, or destroy() of this
                        # run would delete the cache with it
                        "vibeshield.sandbox_run": "cache",
                    }
                },
            )
        snapshot = build.commit(
            repository="vibeshield-sbx",
            tag=f"run-{run.pk}",
            conf={"Labels": {LABEL: "true", "vibeshield.sandbox_run": str(run.pk)}},
        )
        build.remove(force=True)
        run.container_ids = []
        run.save(update_fields=["container_ids"])

        _start_services(client, run, config.get("services") or [])

        primary = next((a for a in apps if a["path"] == app_root), None)
        start_command = default_start_command(primary, config, workspace)
        name = f"vs-sbx-{run.pk}"
        spec = _spec(run, network=settings.SANDBOX_RUN_NETWORK, phase="run")
        spec["environment"] = {
            **spec["environment"],
            **app_path_env(apps, app_root),
            **env,
            "PORT": str(port),
            "HOST": "0.0.0.0",
        }
        spec["working_dir"] = _container_dir(app_root)
        app = client.containers.create(
            snapshot.id,
            command=with_stubs(
                with_setup(shlex.split(sandbox_command(start_command)), config),
                config.get("services") or [],
            ),
            name=name,
            hostname=name,
            **spec,
        )
        run.container_ids = [*run.container_ids, app.id]
        run.image = f"vibeshield-sbx:run-{run.pk}"
        run.status = SandboxStatus.RUNNING
        base_url = f"http://{name}:{port}"
        run.runtime = {
            "base_url": base_url,
            "container": name,
            "port": port,
            "health_path": health_path,
            "sessions": {},
            "snapshot": snapshot.id,
            "env": env,
            "services": config.get("services") or [],
            "app_root": app_root,
            "apps": apps,
            "test_accounts": config.get("test_accounts") or {},
            "dependency_cache": "hit" if cached is not None else "miss",
        }
        run.save()
        app.start()
        setup_time = 120 * len(config.get("setup_commands") or [])
        deadline = time.monotonic() + settings.SANDBOX_HEALTH_TIMEOUT + setup_time
        while time.monotonic() < deadline:
            app.reload()
            if app.status not in {"running", "created"}:
                raise SandboxError(f"app exited during start-up:\n{_logs(app, 40)}")
            if _http_ready(base_url + health_path):
                return run
            time.sleep(1)
        raise SandboxError(f"app did not answer on {health_path} in time:\n{_logs(app, 40)}")
    except Exception as exc:
        run.status = SandboxStatus.FAILED
        run.error = {"code": "sandbox_start_failed", "message": str(exc)[-3000:]}
        run.logs_excerpt = str(exc)[-3000:]
        run.save()
        destroy(run)
        raise SandboxError(str(exc)) from exc


def _container_dir(app_path: str) -> str:
    return "/app" if app_path in ("", ".") else f"/app/{app_path.strip('/')}"


def resolve_apps(workspace: Path, config: dict) -> tuple[list[dict], str]:
    """All Node apps in the workspace and the folder of the app the sandbox runs (D-039)."""
    from scans.apps import detect_apps, primary_app

    apps = detect_apps(workspace) or [{"path": ".", "role": "backend", "has_lockfile": False}]
    root = (config.get("app_root") or "").strip().strip("/")
    if root:
        if not any(a["path"] == root for a in apps):
            raise SandboxError(
                f"app_root {root!r} is not an app (no package.json or Python manifest)"
            )
        return apps, root
    primary = primary_app(apps)
    return apps, primary["path"] if primary else "."


def _python_install(app_dir: Path) -> str:
    """Python apps get their own virtualenv in their folder (D-041)."""
    pip = ".venv/bin/pip install --no-cache-dir --disable-pip-version-check -q"
    if (app_dir / "requirements.txt").is_file():
        target = f"{pip} -r requirements.txt"
    elif (app_dir / "pyproject.toml").is_file() or (app_dir / "setup.py").is_file():
        target = f"{pip} ."
    else:
        target = "true"
    return f"python -m venv .venv && {target}"


def app_path_env(apps: list[dict], app_path: str) -> dict[str, str]:
    """PATH (and venv) so commands of a Python app use its virtualenv."""
    app = next((a for a in apps if a["path"] == app_path), None)
    if not app or app.get("runtime") != "python":
        return {}
    venv = f"{_container_dir(app_path)}/.venv"
    return {"VIRTUAL_ENV": venv, "PATH": f"{venv}/bin:/usr/local/bin:/usr/bin:/bin"}


def default_start_command(app: dict | None, config: dict, workspace: Path) -> str:
    """`npm start` unless the app is Python and no command was configured (D-041)."""
    command = config.get("start_command") or "npm start"
    if not app or app.get("runtime") != "python" or command != "npm start":
        return command
    port, app_dir = config["app_port"], workspace / app["path"]
    if app.get("framework") == "django":
        return f"python manage.py runserver 0.0.0.0:{port} --noreload"
    module = next(
        (m for m in ("main", "app", "server", "wsgi", "asgi") if (app_dir / f"{m}.py").is_file()),
        "app",
    )
    if app.get("framework") in {"fastapi", "starlette"}:
        return f"uvicorn {module}:app --host 0.0.0.0 --port {port}"
    if app.get("framework") == "flask":
        return f"flask --app {module} run --host 0.0.0.0 --port {port}"
    return f"python {module}.py"


def install_script(apps: list[dict], workspace: Path) -> str:
    """Install dependencies for every app (npm workspaces: once at the root)."""
    flags = "--no-audit --no-fund --loglevel=error"
    steps = []
    workspace_root = any(a["path"] == "." and a.get("role") == "workspace" for a in apps)
    for app in apps[:6]:
        directory = shlex.quote(_container_dir(app["path"]))
        if app.get("runtime") == "python":
            steps.append(f"(cd {directory} && {_python_install(workspace / app['path'])})")
            continue
        if workspace_root and app["path"] != ".":
            continue  # installed by the workspace root
        # A patch may change package.json (dependency fix): `npm ci` then refuses the stale
        # lockfile and `npm install` regenerates it (copied back for the diff).
        if (workspace / app["path"] / "package-lock.json").is_file():
            install = f"npm ci {flags} || npm install {flags}"
        else:
            install = f"npm install {flags}"
        steps.append(f"(cd {directory} && ({install}))")
    return " && ".join(steps) or f"npm install {flags}"


def _copy_back_lockfile(container, workspace: Path, app_path: str = ".") -> None:
    """Bring a regenerated package-lock.json back into the patched workspace."""
    target = workspace / app_path / "package-lock.json"
    try:
        stream, _ = container.get_archive(f"{_container_dir(app_path)}/package-lock.json")
    except Exception:
        return
    data = io.BytesIO(b"".join(stream))
    with tarfile.open(fileobj=data) as tar:
        member = tar.getmember("package-lock.json")
        if member.isfile() and member.size < 20_000_000:
            content = tar.extractfile(member).read()
            target.write_bytes(content)


def run_command(
    run: SandboxRun, argv: list[str], *, timeout: int, label: str, app_path: str | None = None
) -> dict:
    """Run a one-off command (e.g. `npm test`) in a fresh container from the run's snapshot,
    on the internal network, with the same locked-down spec. Never reaches the internet."""
    client = docker_client()
    snapshot = (run.runtime or {}).get("snapshot")
    if not snapshot:
        raise SandboxError("sandbox has no snapshot to run commands from")
    spec = _spec(run, network=settings.SANDBOX_RUN_NETWORK, phase=label)
    spec["working_dir"] = _container_dir(
        app_path if app_path is not None else (run.runtime or {}).get("app_root", ".")
    )
    spec["environment"] = {
        **spec["environment"],
        **((run.runtime or {}).get("env") or {}),
        "CI": "true",
        "NODE_ENV": "test",
    }
    target_app = app_path if app_path is not None else (run.runtime or {}).get("app_root", ".")
    spec["environment"].update(app_path_env((run.runtime or {}).get("apps", []), target_app))
    container = client.containers.create(
        snapshot,
        command=with_stubs(argv, (run.runtime or {}).get("services") or []),
        name=f"vs-sbx-{run.pk}-{label}",
        **spec,
    )
    started = time.monotonic()
    try:
        container.start()
        try:
            exit_code = container.wait(timeout=timeout)["StatusCode"]
            timed_out = False
        except Exception:
            exit_code, timed_out = None, True
        output = _logs(container, 400)[-20_000:]
    finally:
        container.remove(force=True)
    return {
        "exit_code": exit_code,
        "timed_out": timed_out,
        "output": output,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }


def destroy(run: SandboxRun) -> SandboxRun:
    """Remove the run's containers and snapshot image. Safe to call more than once."""
    if run.destroyed_at:
        return run
    try:
        client = docker_client()
        for container in client.containers.list(
            all=True, filters={"label": f"vibeshield.sandbox_run={run.pk}"}
        ):
            if not run.logs_excerpt:
                run.logs_excerpt = _logs(container, 100)[-5000:]
            container.remove(force=True, v=True)
        for image in client.images.list(filters={"label": f"vibeshield.sandbox_run={run.pk}"}):
            client.images.remove(image.id, force=True)
    except Exception as exc:  # recorded; the reaper retries by label
        logger.warning("Sandbox SB-%s cleanup problem: %s", run.pk, exc)
        run.error = {**(run.error or {}), "cleanup": str(exc)[:500]}
    if run.status in {SandboxStatus.RUNNING, SandboxStatus.BUILDING, SandboxStatus.QUEUED}:
        run.status = SandboxStatus.SUCCEEDED
    run.destroyed_at = timezone.now()
    run.finished_at = run.finished_at or run.destroyed_at
    run.save()
    return run


def reap_orphans() -> int:
    """Remove every VibeShield sandbox container/image left behind (worker start-up)."""
    client = docker_client()
    removed = 0
    for container in client.containers.list(all=True, filters={"label": f"{LABEL}=true"}):
        container.remove(force=True, v=True)
        removed += 1
    for image in client.images.list(filters={"label": f"{LABEL}=true"}):
        client.images.remove(image.id, force=True)
    SandboxRun.objects.filter(destroyed_at__isnull=True).update(
        destroyed_at=timezone.now(), status=SandboxStatus.FAILED
    )
    return removed


def dependency_key(workspace: Path, install: str) -> str:
    """Hash of every dependency file (path + content), the install script and base image."""
    digest = hashlib.sha256(f"{settings.SANDBOX_BASE_IMAGE}\n{install}\n".encode())
    for dirpath, dirnames, filenames in os.walk(workspace):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
        for name in sorted(filenames):
            if name in DEPENDENCY_FILES or (
                name.startswith("requirements") and name.endswith((".txt", ".in"))
            ):
                path = Path(dirpath) / name
                if path.is_symlink():
                    continue
                digest.update(path.relative_to(workspace).as_posix().encode() + b"\0")
                digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()[:16]


def _cached_image(client, tag: str):
    import docker

    try:
        return client.images.get(tag)
    except docker.errors.ImageNotFound:
        return None


def _gc_scan_caches(client) -> None:
    """Drop dependency caches of scans that are no longer running."""
    from scans.models import Scan

    images = client.images.list(filters={"label": CACHE_LABEL})
    active = set(Scan.objects.filter(status__in=["queued", "running"]).values_list("pk", flat=True))
    for image in images:
        scan_id = (image.labels or {}).get(CACHE_LABEL, "")
        if not scan_id.isdigit() or int(scan_id) not in active:
            try:
                client.images.remove(image.id, force=True)
            except Exception as exc:  # in use by a running build: next time
                logger.info("cache image %s not removed yet: %s", image.short_id, exc)


def sandbox_command(raw: str) -> str:
    """Validate a start command again at use time (already validated in scan settings)."""
    if any(ch in raw for ch in ";&|`$<>\n"):
        raise SandboxError("shell operators are not allowed in the start command")
    return raw
