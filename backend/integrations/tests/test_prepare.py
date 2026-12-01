"""PREPARE_REPOSITORY handler."""

import subprocess

import pytest
from django.utils import timezone

from agents.handlers import NonRetryableError
from agents.models import AgentTask, TaskType
from integrations import prepare
from scans.workspace import repo_dir

pytestmark = pytest.mark.django_db


@pytest.fixture
def local_scan(scan, settings, tmp_path):
    root = tmp_path / "benchmarks"
    app = root / "orders-idor"
    (app / "routes").mkdir(parents=True)
    (app / "node_modules" / "x").mkdir(parents=True)
    (app / "package.json").write_text('{"name": "orders-idor"}')
    (app / "routes" / "orders.js").write_text("module.exports = {};\n")
    (app / "node_modules" / "x" / "index.js").write_text("ignored\n")
    settings.BENCHMARKS_ROOT = root
    repo = scan.repository
    repo.provider, repo.owner, repo.name = "local", "benchmarks", "orders-idor"
    repo.authorized_at = timezone.now()
    repo.save()
    return scan


def _task(scan):
    return AgentTask.objects.create(scan=scan, type=TaskType.PREPARE_REPOSITORY, queue="scan_queue")


def test_local_benchmark_is_copied_and_committed(local_scan):
    result = prepare.prepare_repository(_task(local_scan))
    dest = repo_dir(local_scan.pk)
    assert (dest / "routes" / "orders.js").is_file()
    assert not (dest / "node_modules").exists()
    head = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    assert result.output["commit_sha"] == head and result.output["files"] == 2
    local_scan.refresh_from_db()
    assert local_scan.commit_sha == head


def test_rerun_replaces_the_workspace(local_scan):
    prepare.prepare_repository(_task(local_scan))
    (repo_dir(local_scan.pk) / "stale.txt").write_text("old")
    prepare.prepare_repository(_task(local_scan))
    assert not (repo_dir(local_scan.pk) / "stale.txt").exists()


def test_unauthorized_repository_is_never_prepared(scan):
    with pytest.raises(NonRetryableError):
        prepare.prepare_repository(_task(scan))


def test_missing_benchmark_is_non_retryable(local_scan, settings, tmp_path):
    settings.BENCHMARKS_ROOT = tmp_path / "empty"
    with pytest.raises(NonRetryableError):
        prepare.prepare_repository(_task(local_scan))


def test_github_clone_keeps_token_out_of_url_and_disk(scan, settings, monkeypatch):
    settings.GITHUB_TOKEN = "github_pat_TESTONLY"
    repo = scan.repository
    repo.authorized_at = timezone.now()
    repo.save()
    calls = []

    def fake_git(args, cwd=None, extra_config=None):
        calls.append((args, extra_config))
        if args[0] == "clone":
            repo_dir(scan.pk).mkdir(parents=True)
            return ""
        return "0123456789abcdef0123456789abcdef01234567"

    monkeypatch.setattr(prepare, "_git", fake_git)
    result = prepare.prepare_repository(_task(scan))
    clone_args, clone_config = calls[0]
    assert "github_pat_TESTONLY" not in " ".join(clone_args)
    assert clone_args[-2] == "https://github.com/keertana-test/orders-app.git"
    assert clone_config[0] == "-c" and clone_config[1].startswith(
        "http.extraHeader=Authorization: Basic "
    )
    assert result.output["commit_sha"].startswith("0123")


def test_git_hardening_flags():
    joined = " ".join(prepare.SAFE_GIT)
    assert "protocol.file.allow=never" in joined
    assert "core.hooksPath=/dev/null" in joined
