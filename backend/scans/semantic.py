"""pgvector semantic search over CodeChunk (Feature 6). Wired into `search_code`."""

from tools.registry import ToolContext, ToolError


def semantic_search(ctx: ToolContext, query: str, max_results: int) -> dict:
    raise ToolError("semantic search is not available yet (code indexing lands with Feature 6)")
