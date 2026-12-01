"""Code index + pgvector semantic search (Feature 6). Uses the deterministic fake embedder."""

import pytest

from agents.models import AgentTask, TaskType
from scans.indexing import index_workspace, iter_chunks
from scans.models import CodeChunk
from tools.executor import execute_tool
from vibeshield.llm import LLMError

pytestmark = pytest.mark.django_db


def test_chunks_skip_dependencies_and_overlap(workspace):
    (workspace / "big.js").write_text("\n".join(f"line {i}" for i in range(1, 101)))
    chunks = [(path, first, last) for path, first, last, _ in iter_chunks(workspace)]
    assert not any(path.startswith("node_modules") for path, *_ in chunks)
    big = [c for c in chunks if c[0] == "big.js"]
    assert big == [("big.js", 1, 40), ("big.js", 31, 70), ("big.js", 61, 100)]


def test_index_and_semantic_search(scan, workspace):
    stats = index_workspace(scan, workspace)
    assert stats["indexed"] == CodeChunk.objects.filter(scan=scan).count() >= 3
    task = AgentTask.objects.create(scan=scan, type=TaskType.INVESTIGATE_FINDING, queue="q")
    result = execute_tool(
        "search_code",
        {"query": "find order by id from req.params", "mode": "semantic"},
        caller="investigation",
        agent_task=task,
    )
    assert result.ok, result.error
    assert result.output["matches"][0]["path"] == "routes/orders.js"
    assert 0 < result.output["matches"][0]["similarity"] <= 1


def test_reindex_replaces_chunks(scan, workspace):
    index_workspace(scan, workspace)
    first = CodeChunk.objects.filter(scan=scan).count()
    index_workspace(scan, workspace)
    assert CodeChunk.objects.filter(scan=scan).count() == first


def test_embedding_failure_does_not_break_preparation(scan, workspace, monkeypatch):
    class Down:
        name = "down"

        def embed(self, texts):
            raise LLMError("ollama unreachable")

    monkeypatch.setattr("scans.indexing.get_embedder", lambda: Down())
    assert index_workspace(scan, workspace)["indexed"] == 0


def test_semantic_search_without_index_fails_cleanly(scan, workspace):
    task = AgentTask.objects.create(scan=scan, type=TaskType.INVESTIGATE_FINDING, queue="q")
    result = execute_tool(
        "search_code",
        {"query": "orders", "mode": "semantic"},
        caller="investigation",
        agent_task=task,
    )
    assert result.status == "failed" and "no code index" in result.error["message"]
