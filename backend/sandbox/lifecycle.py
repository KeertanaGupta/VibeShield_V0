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
EXCLUDE_DIRS = {".git", "node_modules", ".next", "dist", "coverage"}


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


def start(
    run: SandboxRun, workspace: Path, *, start_command: str, port: int, health_path: str
) -> SandboxRun:
    """Build and start the app for `run`; on any failure everything is destroyed."""
    client = docker_client()
    run.status = SandboxStatus.BUILDING
    run.started_at = timezone.now()
    run.limits = _limits()
    run.image = settings.SANDBOX_BASE_IMAGE
    run.network = settings.SANDBOX_RUN_NETWORK
    run.workspace_ref = str(workspace)
    run.save()
    try:
        _ensure_networks(client)
        _ensure_image(client)
        has_lock = (workspace / "package-lock.json").is_file()
        flags = "--no-audit --no-fund --loglevel=error"
        # A patch may change package.json (dependency fix): `npm ci` then refuses the stale
        # lockfile and `npm install` regenerates it (copied back below for the diff).
        install = f"npm ci {flags} || npm install {flags}" if has_lock else f"npm install {flags}"
        build = client.containers.create(
            settings.SANDBOX_BASE_IMAGE,
            command=["sh", "-c", install],
            name=f"vs-sbx-{run.pk}-build",
            **_spec(run, network=settings.SANDBOX_BUILD_NETWORK, phase="build"),
        )
        run.container_ids = [build.id]
        run.save(update_fields=["container_ids"])
        build.put_archive("/", _workspace_archive(workspace))
        build.start()
        try:
            exit_code = build.wait(timeout=settings.SANDBOX_BUILD_TIMEOUT)["StatusCode"]
        except Exception as exc:
            raise SandboxError(f"dependency install timed out: {exc}") from exc
        if exit_code != 0:
            raise SandboxError(f"dependency install failed ({exit_code}):\n{_logs(build, 40)}")
        if run.patch_id:
            _copy_back_lockfile(build, workspace)
        snapshot = build.commit(
            repository="vibeshield-sbx",
            tag=f"run-{run.pk}",
            conf={"Labels": {LABEL: "true", "vibeshield.sandbox_run": str(run.pk)}},
        )
        build.remove(force=True)

        name = f"vs-sbx-{run.pk}"
        spec = _spec(run, network=settings.SANDBOX_RUN_NETWORK, phase="run")
        spec["environment"] = {**spec["environment"], "PORT": str(port), "HOST": "0.0.0.0"}
        app = client.containers.create(
            snapshot.id, command=shlex.split(start_command), name=name, hostname=name, **spec
        )
        run.container_ids = [app.id]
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
        }
        run.save()
        app.start()
        deadline = time.monotonic() + settings.SANDBOX_HEALTH_TIMEOUT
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


def _copy_back_lockfile(container, workspace: Path) -> None:
    """Bring a regenerated package-lock.json back into the patched workspace."""
    try:
        stream, _ = container.get_archive("/app/package-lock.json")
    except Exception:
        return
    data = io.BytesIO(b"".join(stream))
    with tarfile.open(fileobj=data) as tar:
        member = tar.getmember("package-lock.json")
        if member.isfile() and member.size < 20_000_000:
            content = tar.extractfile(member).read()
            (workspace / "package-lock.json").write_bytes(content)


def run_command(run: SandboxRun, argv: list[str], *, timeout: int, label: str) -> dict:
    """Run a one-off command (e.g. `npm test`) in a fresh container from the run's snapshot,
    on the internal network, with the same locked-down spec. Never reaches the internet."""
    client = docker_client()
    snapshot = (run.runtime or {}).get("snapshot")
    if not snapshot:
        raise SandboxError("sandbox has no snapshot to run commands from")
    spec = _spec(run, network=settings.SANDBOX_RUN_NETWORK, phase=label)
    spec["environment"] = {**spec["environment"], "CI": "true", "NODE_ENV": "test"}
    container = client.containers.create(
        snapshot, command=argv, name=f"vs-sbx-{run.pk}-{label}", **spec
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
            container.remove(force=True)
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
        container.remove(force=True)
        removed += 1
    for image in client.images.list(filters={"label": f"{LABEL}=true"}):
        client.images.remove(image.id, force=True)
    SandboxRun.objects.filter(destroyed_at__isnull=True).update(
        destroyed_at=timezone.now(), status=SandboxStatus.FAILED
    )
    return removed


def sandbox_command(raw: str) -> str:
    """Validate a start command again at use time (already validated in scan settings)."""
    if any(ch in raw for ch in ";&|`$<>\n"):
        raise SandboxError("shell operators are not allowed in the start command")
    return raw
