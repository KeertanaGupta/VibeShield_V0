"""Abstract base models shared by the VibeShield apps."""

from django.db import models


class TimeStampedModel(models.Model):
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


class TrackedExecution(models.Model):
    """Fields every task-like record carries (design doc §12, rule 5).

    `status` is declared by each subclass with its own choices.
    """

    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    # {"code": "...", "message": "...", "detail": {...}}; null when there was no error.
    error = models.JSONField(null=True, blank=True)

    class Meta:
        abstract = True
