"""Deterministic fake embedder for tests and offline development (D-004).

A hashed bag-of-tokens vector: texts that share identifiers end up close in cosine distance,
which is enough to exercise pgvector search without a model.
"""

from __future__ import annotations

import hashlib
import math
import re

from django.conf import settings

_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+")


def _tokens(text: str) -> list[str]:
    words: list[str] = []
    for token in _TOKEN.findall(text):
        words.append(token.lower())
        # split camelCase / snake_case so "findById" ~ "find by id"
        for part in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", token):
            words.append(part.lower())
    return words


class FakeEmbedder:
    name = "fake"

    def __init__(self, dimensions: int | None = None):
        self.dimensions = dimensions or settings.EMBEDDING_DIMENSIONS

    def _embed_one(self, text: str) -> list[float]:
        vector = [0.0] * self.dimensions
        for token in _tokens(text):
            digest = hashlib.sha256(token.encode()).digest()
            index = int.from_bytes(digest[:4], "big") % self.dimensions
            vector[index] += 1.0 if digest[4] % 2 == 0 else -1.0
        norm = math.sqrt(sum(v * v for v in vector))
        if norm == 0:
            vector[0] = 1.0
            return vector
        return [v / norm for v in vector]

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_one(t) for t in texts]
