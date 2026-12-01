import subprocess

import pytest

from agents.models import AgentTask, TaskType
from tools.executor import execute_tool

pytestmark = pytest.mark.django_db


@pytest.fixture
def task(scan):
    return AgentTask.objects.create(scan=scan, type=TaskType.MAP_APPLICATION, queue="scan_queue")


def call(task, name, **arguments):
    return execute_tool(name, arguments, caller="mapper", agent_task=task)


def test_list_files_top_level_skips_node_modules(task, workspace):
    result = call(task, "list_files")
    assert result.ok
    paths = {e["path"] for e in result.output["entries"]}
    assert paths == {"app.js", "package.json", "routes"}


def test_list_files_recursive(task, workspace):
    result = call(task, "list_files", recursive=True)
    paths = {e["path"] for e in result.output["entries"]}
    assert "routes/orders.js" in paths
    assert not any(p.startswith("node_modules") for p in paths)


def test_read_file_line_range(task, workspace):
    result = call(task, "read_file", path="routes/orders.js", start_line=2, end_line=3)
    assert result.ok
    assert result.output["start_line"] == 2 and result.output["end_line"] == 3
    assert result.output["content"].startswith("  const order")
    assert result.output["total_lines"] == 4


def test_read_file_rejects_binary(task, workspace):
    (workspace / "logo.png").write_bytes(b"\x89PNG\0\0data")
    assert call(task, "read_file", path="logo.png").status == "failed"


def test_read_missing_file_fails(task, workspace):
    assert call(task, "read_file", path="nope.js").status == "failed"


def test_search_code_text(task, workspace):
    result = call(task, "search_code", query="FINDBYID")
    assert result.ok
    assert result.output["matches"] == [
        {
            "path": "routes/orders.js",
            "line": 2,
            "text": "  const order = await db.orders.findById(req.params.id);",
        }
    ]


def test_search_code_glob_and_case(task, workspace):
    assert call(task, "search_code", query="express", file_glob="*.json").output["matches"] == []
    assert call(task, "search_code", query="FINDBYID", case_sensitive=True).output["matches"] == []


def test_semantic_search_not_available_yet(task, workspace):
    assert call(task, "search_code", query="orders", mode="semantic").status == "failed"


def _git(cwd, *args):
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True)


def test_inspect_git_diff(task, workspace):
    _git(workspace, "init", "-q")
    _git(workspace, "-c", "user.email=t@t", "-c", "user.name=t", "add", "-A")
    _git(workspace, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "one")
    (workspace / "app.js").write_text("changed\n")
    _git(workspace, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qam", "two")
    base = subprocess.run(
        ["git", "-C", str(workspace), "rev-parse", "HEAD~1"], capture_output=True, text=True
    ).stdout.strip()
    result = call(task, "inspect_git_diff", base=base)
    assert result.ok
    assert result.output["files"] == ["M\tapp.js"]
    assert "+changed" in result.output["diff"]


@pytest.mark.parametrize("ref", ["--output=/tmp/x", "HEAD; rm -rf /", "main..evil"])
def test_inspect_git_diff_rejects_non_commit_refs(task, workspace, ref):
    assert call(task, "inspect_git_diff", base=ref).status == "denied"
