from django.db import models

from vibeshield.model_base import TimeStampedModel


class PullRequestStatus(models.TextChoices):
    PENDING = "pending"
    OPENED = "opened"
    FAILED = "failed"
    EXPORTED = "exported"  # local benchmark: approved patch written to a .patch file
    MERGED = "merged"
    CLOSED = "closed"


class PullRequest(TimeStampedModel):
    """A PR VibeShield opened on the scanned repository. Requires an Approval (design rule 6)."""

    finding = models.ForeignKey(
        "findings.Finding", on_delete=models.CASCADE, related_name="pull_requests"
    )
    patch = models.ForeignKey(
        "remediation.Patch", on_delete=models.PROTECT, related_name="pull_requests"
    )
    approval = models.ForeignKey(
        "remediation.Approval", on_delete=models.PROTECT, related_name="pull_requests"
    )
    branch_name = models.CharField(max_length=255)
    number = models.PositiveIntegerField(null=True, blank=True)
    url = models.URLField(blank=True)
    status = models.CharField(
        max_length=20, choices=PullRequestStatus.choices, default=PullRequestStatus.PENDING
    )
    error = models.JSONField(null=True, blank=True)

    def __str__(self) -> str:
        return f"PR #{self.number or '?'} for F-{self.finding_id}"


class GitHubCredential(TimeStampedModel):
    """A user's own GitHub token (D-051), so every user connects and scans their own
    repositories. Stored encrypted (Fernet); the plain token is never stored, logged or
    returned by the API — only its last four characters are kept for display."""

    user = models.OneToOneField(
        "projects.User", on_delete=models.CASCADE, related_name="github_credential"
    )
    token_encrypted = models.TextField()
    token_last4 = models.CharField(max_length=4)
    github_login = models.CharField(max_length=100)
    verified_at = models.DateTimeField()

    def __str__(self) -> str:
        return f"GitHub token of @{self.github_login} (…{self.token_last4})"
