"""Project and repository services (Feature 1)."""

from __future__ import annotations

from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from pydantic import ValidationError as PydanticValidationError
from rest_framework.exceptions import PermissionDenied, ValidationError

from integrations.github import (
    GitHubError,
    RepositoryNotAuthorized,
    parse_repository,
    verify_repository_access,
)
from projects.models import Project, Repository
from projects.scan_settings import normalize


def clean_scan_settings(raw) -> dict:
    try:
        return normalize(raw)
    except PydanticValidationError as exc:
        raise ValidationError(
            {"scan_settings": [f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()]}
        ) from exc


def list_benchmarks() -> list[dict]:
    """Intentionally vulnerable benchmark apps shipped in this repository (Feature 20)."""
    root = Path(settings.BENCHMARKS_ROOT)
    if not root.is_dir():
        return []
    apps = []
    for path in sorted(p for p in root.iterdir() if p.is_dir()):
        if (path / "VULNERABILITIES.md").is_file() and (path / "ground_truth.json").is_file():
            readme = path / "README.md"
            title = path.name
            if readme.is_file():
                first = readme.read_text(encoding="utf-8").splitlines()[:1]
                title = first[0].lstrip("# ").strip() if first else path.name
            apps.append({"name": path.name, "title": title})
    return apps


@transaction.atomic
def connect_github_repository(project: Project, user, repository: str) -> Repository:
    if project.owner_id != user.pk:
        raise PermissionDenied("Only the project owner can connect a repository.")
    try:
        owner, name = parse_repository(repository)
        result = verify_repository_access(user, owner, name)
    except RepositoryNotAuthorized as exc:
        raise PermissionDenied(str(exc)) from exc
    except GitHubError as exc:
        raise ValidationError({"repository": str(exc)}) from exc
    repo, _ = Repository.objects.update_or_create(
        project=project,
        defaults={
            "provider": "github",
            "owner": result.owner,
            "name": result.name,
            "default_branch": result.default_branch,
            "clone_url": result.clone_url,
            "authorized_at": timezone.now(),
            "authorization_evidence": result.evidence,
        },
    )
    return repo


def _apply_benchmark_test_accounts(project: Project, benchmark: str) -> None:
    """Benchmarks document their seeded TEST users and how to run them (README); configure
    them for validation. Only `test_users`, `login` and `sandbox` are read from
    ground_truth.json — never the vulnerabilities — so the benchmark stays a fair test.
    """
    import json

    truth_path = Path(settings.BENCHMARKS_ROOT) / benchmark / "ground_truth.json"
    if not truth_path.is_file():
        return
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    login = truth.get("login", {})
    current = clean_scan_settings(project.scan_settings)
    for key in (
        "build_command",
        "start_command",
        "setup_commands",
        "services",
        "env",
        "app_port",
        "health_path",
        "app_root",
        "app_overrides",
    ):
        if key in truth.get("sandbox", {}):
            current[key] = truth["sandbox"][key]
    current["test_accounts"] = {
        "login_path": login.get("path", "/api/login"),
        "login_mode": login.get("mode", "token"),
        "login_format": login.get("format", "json"),
        "username_field": login.get("username_field", "username"),
        "password_field": login.get("password_field", "password"),
        "token_field": login.get("token_field", "token"),
        "scheme": login.get("scheme", "Bearer"),
        "users": [
            {"username": u["username"], "password": u["password"], "role": u.get("role", "user")}
            for u in truth.get("test_users", [])
        ][:5],
    }
    project.scan_settings = clean_scan_settings(current)
    project.save(update_fields=["scan_settings", "updated_at"])


@transaction.atomic
def connect_local_benchmark(
    project: Project, user, benchmark: str, *, zero_config: bool = False
) -> Repository:
    """Benchmark apps live in this repository, which the user owns (D-031).

    `zero_config` (D-046) ignores the benchmark's documented settings and test users, the way
    a real repository is scanned: everything is detected and test accounts are created."""
    if project.owner_id != user.pk:
        raise PermissionDenied("Only the project owner can connect a repository.")
    names = {b["name"] for b in list_benchmarks()}
    if benchmark not in names:
        raise ValidationError({"benchmark": f"Unknown benchmark app: {benchmark!r}"})
    if zero_config:
        project.scan_settings = clean_scan_settings({})
        project.save(update_fields=["scan_settings", "updated_at"])
    else:
        _apply_benchmark_test_accounts(project, benchmark)
    repo, _ = Repository.objects.update_or_create(
        project=project,
        defaults={
            "provider": "local",
            "owner": "benchmarks",
            "name": benchmark,
            "default_branch": "main",
            "clone_url": f"file:///benchmarks/{benchmark}",
            "authorized_at": timezone.now(),
            "authorization_evidence": {
                "method": "local_benchmark",
                "note": "intentionally vulnerable app shipped in the VibeShield repository",
                "checked_at": timezone.now().isoformat(),
            },
        },
    )
    return repo
