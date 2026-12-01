from django.conf import settings
from django.db import models
from pgvector.django import HnswIndex, VectorField

from vibeshield.model_base import TimeStampedModel, TrackedExecution


class ScanStatus(models.TextChoices):
    """Architecture §6.2."""

    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_REVIEW = "awaiting_review"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanPhase(models.TextChoices):
    PENDING = "pending"
    PREPARING = "preparing"
    MAPPING = "mapping"
    DETECTING = "detecting"
    PROCESSING_FINDINGS = "processing_findings"
    DONE = "done"


class Scan(TimeStampedModel, TrackedExecution):
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE, related_name="scans")
    repository = models.ForeignKey(
        "projects.Repository", on_delete=models.CASCADE, related_name="scans"
    )
    commit_sha = models.CharField(max_length=40, blank=True)
    status = models.CharField(max_length=20, choices=ScanStatus.choices, default=ScanStatus.QUEUED)
    phase = models.CharField(max_length=30, choices=ScanPhase.choices, default=ScanPhase.PENDING)
    # Written by the Mapper Agent (Feature 3).
    app_map = models.JSONField(default=dict, blank=True)
    # Previous scan, for diff-based rescans (Feature 18).
    parent_scan = models.ForeignKey(
        "self", null=True, blank=True, on_delete=models.SET_NULL, related_name="child_scans"
    )
    llm_tokens_used = models.PositiveIntegerField(default=0)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="scans",
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"S-{self.pk}"


class CodeChunk(models.Model):
    """An embedded slice of a scanned file for pgvector semantic search (D-021, Feature 6)."""

    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name="code_chunks")
    file_path = models.CharField(max_length=1024)
    start_line = models.PositiveIntegerField()
    end_line = models.PositiveIntegerField()
    content_hash = models.CharField(max_length=64)
    content = models.TextField()
    embedding = VectorField(dimensions=settings.EMBEDDING_DIMENSIONS, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=["scan", "file_path"]),
            HnswIndex(
                name="codechunk_embedding_hnsw",
                fields=["embedding"],
                m=16,
                ef_construction=64,
                opclasses=["vector_cosine_ops"],
            ),
        ]

    def __str__(self) -> str:
        return f"{self.file_path}:{self.start_line}-{self.end_line}"
