from django.conf import settings
from django.contrib.auth.models import AbstractUser
from django.db import models

from vibeshield.model_base import TimeStampedModel


class User(AbstractUser):
    """Custom user (D-022). `github_username` must match the GitHub token's account (D-005)."""

    github_username = models.CharField(max_length=39, blank=True)


class Project(TimeStampedModel):
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="projects"
    )
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    # Validated by a schema from Feature 1 on (D-016).
    scan_settings = models.JSONField(default=dict, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["owner", "name"], name="unique_project_name_per_owner")
        ]

    def __str__(self) -> str:
        return self.name


class Repository(TimeStampedModel):
    """The one authorized GitHub repository connected to a project."""

    project = models.OneToOneField(Project, on_delete=models.CASCADE, related_name="repository")
    provider = models.CharField(max_length=20, default="github")
    owner = models.CharField(max_length=100)
    name = models.CharField(max_length=100)
    default_branch = models.CharField(max_length=255, default="main")
    clone_url = models.URLField()
    authorized_at = models.DateTimeField(null=True, blank=True)
    # Result of the GitHub permission check at connect time (D-005).
    authorization_evidence = models.JSONField(default=dict, blank=True)
    last_scanned_commit = models.CharField(max_length=40, blank=True)

    class Meta:
        verbose_name_plural = "repositories"

    def __str__(self) -> str:
        return f"{self.owner}/{self.name}"
