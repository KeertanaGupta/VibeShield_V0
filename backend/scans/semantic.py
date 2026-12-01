"""pgvector semantic search over CodeChunk (Feature 6). Backs `search_code(mode="semantic")`."""

from __future__ import annotations

from pgvector.django import CosineDistance

from scans.models import CodeChunk
from tools.registry import ToolContext, ToolError
from vibeshield.llm import LLMError, get_embedder

MAX_CONTENT = 2_500


def semantic_search(ctx: ToolContext, query: str, max_results: int) -> dict:
    if ctx.scan_id is None:
        raise ToolError("semantic search needs a scan")
    chunks = CodeChunk.objects.filter(scan_id=ctx.scan_id, embedding__isnull=False)
    if not chunks.exists():
        raise ToolError("no code index for this scan; use mode='text'")
    try:
        vector = get_embedder().embed([query])[0]
    except LLMError as exc:
        raise ToolError(f"embedding failed: {exc}") from exc
    rows = chunks.annotate(distance=CosineDistance("embedding", vector)).order_by("distance")[
        : min(max_results, 20)
    ]
    return {
        "query": query,
        "mode": "semantic",
        "matches": [
            {
                "path": row.file_path,
                "start_line": row.start_line,
                "end_line": row.end_line,
                "similarity": round(1 - float(row.distance), 4),
                "content": row.content[:MAX_CONTENT],
            }
            for row in rows
        ],
    }
