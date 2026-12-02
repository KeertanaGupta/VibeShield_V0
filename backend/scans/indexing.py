"""Code index for semantic retrieval (Feature 6, D-004, D-021).

Source files are split into overlapping line windows, embedded through the LLM Gateway's
embedding provider (fake in tests, Ollama nomic-embed-text in development) and stored as
CodeChunk rows with a pgvector column.
"""

from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path

from django.conf import settings
from django.db import transaction

from scans.models import CodeChunk
from vibeshield.llm import LLMError, get_embedder

logger = logging.getLogger(__name__)

INDEX_EXT = {
    ".js",
    ".cjs",
    ".mjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".json",
    ".yml",
    ".yaml",
    ".sql",
    ".prisma",
    ".graphql",
    ".py",
    ".go",
    ".java",
    ".php",
    ".rb",
}
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "coverage", ".turbo", ".venv",
             "venv", "site-packages", "__pycache__", "vendor", "target"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
WINDOW = 40
OVERLAP = 10
MAX_FILE_BYTES = 200_000
BATCH = 32


def iter_chunks(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if (
                path.suffix not in INDEX_EXT
                or name in SKIP_FILES
                or path.is_symlink()
                or path.stat().st_size > MAX_FILE_BYTES
            ):
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            rel = path.relative_to(root).as_posix()
            start = 0
            while start < max(len(lines), 1):
                window = lines[start : start + WINDOW]
                if any(line.strip() for line in window):
                    content = "\n".join(window)
                    yield rel, start + 1, start + len(window), content
                if start + WINDOW >= len(lines):
                    break
                start += WINDOW - OVERLAP


def index_workspace(scan, root: Path) -> dict:
    """(Re)build the scan's code index. Never raises for embedding problems."""
    chunks = []
    for rel, first, last, content in iter_chunks(root):
        chunks.append((rel, first, last, content))
        if len(chunks) >= settings.CODE_INDEX_MAX_CHUNKS:
            break
    try:
        embedder = get_embedder()
        vectors: list[list[float]] = []
        for i in range(0, len(chunks), BATCH):
            batch = chunks[i : i + BATCH]
            vectors.extend(embedder.embed([f"{c[0]}\n{c[3]}" for c in batch]))
    except LLMError as exc:
        logger.warning("Code index skipped for S-%s: %s", scan.pk, exc)
        return {"indexed": 0, "skipped_reason": str(exc)[:300]}
    with transaction.atomic():
        CodeChunk.objects.filter(scan=scan).delete()
        CodeChunk.objects.bulk_create(
            [
                CodeChunk(
                    scan=scan,
                    file_path=rel,
                    start_line=first,
                    end_line=last,
                    content_hash=hashlib.sha256(content.encode()).hexdigest(),
                    content=content,
                    embedding=vector,
                )
                for (rel, first, last, content), vector in zip(chunks, vectors, strict=True)
            ],
            batch_size=200,
        )
    return {"indexed": len(chunks), "embedder": embedder.name}
