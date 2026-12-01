from django.db.models import Count
from rest_framework import serializers

from agents.models import AgentRun, AgentTask, StateTransition
from findings.models import Finding
from projects.models import Project
from scans.models import Scan
from tools.models import ToolExecution


class ScanCreateSerializer(serializers.Serializer):
    project = serializers.PrimaryKeyRelatedField(queryset=Project.objects.all())

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        request = self.context.get("request")
        if request is not None:
            self.fields["project"].queryset = Project.objects.filter(owner=request.user)


class ScanSerializer(serializers.ModelSerializer):
    project_name = serializers.CharField(source="project.name", read_only=True)
    repository = serializers.CharField(source="repository.__str__", read_only=True)
    finding_counts = serializers.SerializerMethodField()
    task_counts = serializers.SerializerMethodField()

    class Meta:
        model = Scan
        fields = [
            "id",
            "project",
            "project_name",
            "repository",
            "commit_sha",
            "status",
            "phase",
            "llm_tokens_used",
            "parent_scan",
            "created_at",
            "started_at",
            "finished_at",
            "error",
            "finding_counts",
            "task_counts",
        ]
        read_only_fields = fields

    def get_finding_counts(self, scan):
        rows = scan.findings.values("status").annotate(n=Count("id"))
        return {row["status"]: row["n"] for row in rows}

    def get_task_counts(self, scan):
        rows = scan.tasks.values("status").annotate(n=Count("id"))
        return {row["status"]: row["n"] for row in rows}


class AgentRunSerializer(serializers.ModelSerializer):
    class Meta:
        model = AgentRun
        fields = [
            "id",
            "attempt_no",
            "llm_provider",
            "llm_model",
            "prompt_tokens",
            "completion_tokens",
            "iterations",
            "status",
            "started_at",
            "finished_at",
            "error",
        ]


class AgentTaskSerializer(serializers.ModelSerializer):
    agent = serializers.CharField(source="agent.key", default=None, read_only=True)
    runs = AgentRunSerializer(many=True, read_only=True)

    class Meta:
        model = AgentTask
        fields = [
            "id",
            "type",
            "agent",
            "queue",
            "finding",
            "status",
            "attempt",
            "max_attempts",
            "timeout_seconds",
            "input",
            "result",
            "error",
            "created_at",
            "started_at",
            "finished_at",
            "runs",
        ]


class FindingListSerializer(serializers.ModelSerializer):
    class Meta:
        model = Finding
        fields = [
            "id",
            "scan",
            "category",
            "title",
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
        ]


class TransitionSerializer(serializers.ModelSerializer):
    class Meta:
        model = StateTransition
        fields = [
            "id",
            "object_type",
            "object_id",
            "from_state",
            "to_state",
            "reason",
            "actor",
            "created_at",
        ]


class ToolExecutionSerializer(serializers.ModelSerializer):
    class Meta:
        model = ToolExecution
        fields = [
            "id",
            "tool_name",
            "caller",
            "agent_task",
            "status",
            "arguments",
            "denial_reason",
            "duration_ms",
            "output_sha256",
            "error",
            "created_at",
        ]
