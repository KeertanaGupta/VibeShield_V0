from rest_framework import serializers

from findings.models import Evidence, Finding
from integrations.models import PullRequest
from remediation.models import Approval, Patch, TestRun


class EvidenceSerializer(serializers.ModelSerializer):
    class Meta:
        model = Evidence
        fields = [
            "id",
            "kind",
            "supports",
            "content",
            "produced_by",
            "tool_execution",
            "created_at",
        ]


class PatchSerializer(serializers.ModelSerializer):
    class Meta:
        model = Patch
        fields = ["id", "version", "status", "diff", "files_changed", "rationale", "created_at"]


class TestRunSerializer(serializers.ModelSerializer):
    class Meta:
        model = TestRun
        fields = [
            "id",
            "patch",
            "kind",
            "command",
            "status",
            "passed",
            "summary",
            "output_excerpt",
            "created_at",
        ]


class ApprovalSerializer(serializers.ModelSerializer):
    reviewer = serializers.CharField(source="reviewer.username")

    class Meta:
        model = Approval
        fields = ["id", "patch", "reviewer", "decision", "comment", "created_at"]


class PullRequestSerializer(serializers.ModelSerializer):
    class Meta:
        model = PullRequest
        fields = ["id", "patch", "branch_name", "number", "url", "status", "error", "created_at"]


class FindingDetailSerializer(serializers.ModelSerializer):
    evidence = EvidenceSerializer(many=True, read_only=True)
    patches = PatchSerializer(many=True, read_only=True)
    test_runs = TestRunSerializer(many=True, read_only=True)
    approvals = ApprovalSerializer(many=True, read_only=True)
    pull_requests = PullRequestSerializer(many=True, read_only=True)
    tasks = serializers.SerializerMethodField()
    proof = serializers.SerializerMethodField()
    review_pending = serializers.SerializerMethodField()
    project = serializers.IntegerField(source="scan.project_id", read_only=True)

    class Meta:
        model = Finding
        fields = [
            "id",
            "scan",
            "project",
            "category",
            "title",
            "description",
            "severity",
            "confidence",
            "status",
            "file_path",
            "start_line",
            "end_line",
            "route",
            "http_method",
            "owasp_category",
            "cwe_id",
            "source",
            "created_at",
            "updated_at",
            "evidence",
            "patches",
            "test_runs",
            "approvals",
            "pull_requests",
            "tasks",
            "proof",
            "review_pending",
        ]

    def get_tasks(self, finding):
        return list(
            finding.tasks.order_by("id").values(
                "id", "type", "status", "attempt", "created_at", "finished_at"
            )
        )

    def get_proof(self, finding):
        from integrations.pull_request import proof_summary

        patch = finding.patches.order_by("-version").first()
        return proof_summary(finding, patch) if patch else None

    def get_review_pending(self, finding):
        return (
            finding.status == "fixed"
            and finding.tasks.filter(type="HUMAN_REVIEW", status="waiting_approval").exists()
        )


class ReviewSerializer(serializers.Serializer):
    decision = serializers.ChoiceField(choices=["approved", "rejected"])
    comment = serializers.CharField(required=False, allow_blank=True, max_length=2000)


class FindingSummarySerializer(serializers.ModelSerializer):
    """Row for the cross-project findings list (dashboard)."""

    project = serializers.IntegerField(source="scan.project_id", read_only=True)
    project_name = serializers.CharField(source="scan.project.name", read_only=True)

    class Meta:
        model = Finding
        fields = [
            "id",
            "scan",
            "project",
            "project_name",
            "category",
            "title",
            "severity",
            "confidence",
            "status",
            "file_path",
            "start_line",
            "route",
            "http_method",
            "owasp_category",
            "cwe_id",
            "source",
        ]
        read_only_fields = fields
