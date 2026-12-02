from django.db import models

from vibeshield.model_base import TimeStampedModel


class Category(models.TextChoices):
    """The five MVP vulnerability categories (design doc §15)."""

    BROKEN_ACCESS_CONTROL = "broken_access_control"
    INJECTION = "injection"
    EXPOSED_SECRET = "exposed_secret"
    AUTH_WEAKNESS = "auth_weakness"
    VULNERABLE_DEPENDENCY = "vulnerable_dependency"


class Severity(models.TextChoices):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingStatus(models.TextChoices):
    """Architecture §6.3. Transitions are enforced by the Orchestrator (Feature 11)."""

    CANDIDATE = "candidate"
    INVESTIGATING = "investigating"
    VALIDATING = "validating"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    UNVALIDATED = "unvalidated"
    PATCHING = "patching"
    TESTING = "testing"
    FIXED = "fixed"
    FIX_FAILED = "fix_failed"
    # No safe automatic fix exists (e.g. the app has no login at all): step-by-step guidance
    # is attached for a developer (D-047). Not a failure of a tried fix.
    MANUAL_FIX = "manual_fix"
    APPROVED = "approved"
    PATCH_REJECTED = "patch_rejected"
    PR_OPENED = "pr_opened"
    REGRESSED = "regressed"
    ERROR = "error"


class FindingSource(models.TextChoices):
    SEMGREP = "semgrep"
    GITLEAKS = "gitleaks"
    OSV = "osv"
    CUSTOM_RULE = "custom_rule"
    LLM = "llm"


class Finding(TimeStampedModel):
    scan = models.ForeignKey("scans.Scan", on_delete=models.CASCADE, related_name="findings")
    category = models.CharField(max_length=40, choices=Category.choices)
    title = models.CharField(max_length=300)
    description = models.TextField(blank=True)
    severity = models.CharField(max_length=10, choices=Severity.choices)
    confidence = models.FloatField(default=0.0)
    status = models.CharField(
        max_length=20, choices=FindingStatus.choices, default=FindingStatus.CANDIDATE
    )
    # Location
    file_path = models.CharField(max_length=1024, blank=True)
    start_line = models.PositiveIntegerField(null=True, blank=True)
    end_line = models.PositiveIntegerField(null=True, blank=True)
    route = models.CharField(max_length=500, blank=True)
    http_method = models.CharField(max_length=10, blank=True)
    # Taxonomy (Feature 17)
    owasp_category = models.CharField(max_length=20, blank=True)  # e.g. "A01:2021"
    cwe_id = models.CharField(max_length=20, blank=True)  # e.g. "CWE-639"
    source = models.CharField(max_length=20, choices=FindingSource.choices)
    # Stable identity across scans, for dedup and rescans (Feature 18).
    fingerprint = models.CharField(max_length=64, blank=True, db_index=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(confidence__gte=0.0) & models.Q(confidence__lte=1.0),
                name="finding_confidence_between_0_and_1",
            )
        ]
        indexes = [models.Index(fields=["scan", "status"])]

    def __str__(self) -> str:
        return f"F-{self.pk} {self.title}"


class EvidenceKind(models.TextChoices):
    CODE_SNIPPET = "code_snippet"
    SCANNER_OUTPUT = "scanner_output"
    HTTP_EXCHANGE = "http_exchange"
    SANDBOX_LOG = "sandbox_log"
    TEST_OUTPUT = "test_output"
    REASONING = "reasoning"


class Supports(models.TextChoices):
    FOR = "for"
    AGAINST = "against"
    NEUTRAL = "neutral"


class Evidence(models.Model):
    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name="evidence")
    kind = models.CharField(max_length=20, choices=EvidenceKind.choices)
    supports = models.CharField(max_length=10, choices=Supports.choices, default=Supports.NEUTRAL)
    content = models.JSONField(default=dict)
    produced_by = models.ForeignKey(
        "agents.AgentTask",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="evidence",
    )
    tool_execution = models.ForeignKey(
        "tools.ToolExecution",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="evidence",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name_plural = "evidence"
        ordering = ["created_at"]

    def __str__(self) -> str:
        return f"{self.kind} ({self.supports}) for F-{self.finding_id}"


class SecurityRule(models.Model):
    """AI security memory (Feature 19, D-037): a project-specific rule learned from a verified
    fix, written into the repository's AI-assistant rules files inside the approved PR."""

    project = models.ForeignKey(
        "projects.Project", on_delete=models.CASCADE, related_name="security_rules"
    )
    source_finding = models.ForeignKey(
        Finding, null=True, blank=True, on_delete=models.SET_NULL, related_name="rules"
    )
    key = models.CharField(max_length=200)  # dedupe: category + cwe + subject
    category = models.CharField(max_length=40, choices=Category.choices)
    cwe_id = models.CharField(max_length=20, blank=True)
    title = models.CharField(max_length=200)
    rule = models.TextField()  # imperative guidance for an AI coding assistant
    example = models.TextField(blank=True)  # where it applies in this codebase
    active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["project", "key"], name="unique_rule_per_project")
        ]
        ordering = ["category", "id"]

    def __str__(self) -> str:
        return f"{self.key}: {self.title}"
