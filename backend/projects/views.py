from rest_framework import mixins, serializers, status, viewsets
from rest_framework.decorators import action, api_view
from rest_framework.response import Response

from projects import services
from projects.models import Project, Repository


class RepositorySerializer(serializers.ModelSerializer):
    class Meta:
        model = Repository
        fields = [
            "provider",
            "owner",
            "name",
            "default_branch",
            "clone_url",
            "authorized_at",
            "authorization_evidence",
            "last_scanned_commit",
        ]
        read_only_fields = fields


class ProjectSerializer(serializers.ModelSerializer):
    repository = RepositorySerializer(read_only=True)
    last_scan = serializers.SerializerMethodField()

    class Meta:
        model = Project
        fields = [
            "id",
            "name",
            "description",
            "scan_settings",
            "repository",
            "last_scan",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "repository", "last_scan", "created_at", "updated_at"]

    def validate_scan_settings(self, value):
        return services.clean_scan_settings(value)

    def validate_name(self, value):
        request = self.context["request"]
        existing = Project.objects.filter(owner=request.user, name=value)
        if self.instance is not None:
            existing = existing.exclude(pk=self.instance.pk)
        if existing.exists():
            raise serializers.ValidationError("You already have a project with this name.")
        return value

    def get_last_scan(self, project):
        scan = project.scans.order_by("-created_at").first()
        if scan is None:
            return None
        return {
            "id": scan.pk,
            "status": scan.status,
            "phase": scan.phase,
            "created_at": scan.created_at,
        }


class ConnectRepositorySerializer(serializers.Serializer):
    provider = serializers.ChoiceField(choices=["github", "local"], default="github")
    repository = serializers.CharField(required=False, max_length=200)
    benchmark = serializers.CharField(required=False, max_length=100)

    def validate(self, attrs):
        if attrs["provider"] == "github" and not attrs.get("repository"):
            raise serializers.ValidationError({"repository": "Required for GitHub."})
        if attrs["provider"] == "local" and not attrs.get("benchmark"):
            raise serializers.ValidationError({"benchmark": "Required for local benchmarks."})
        return attrs


class ProjectViewSet(
    mixins.ListModelMixin,
    mixins.CreateModelMixin,
    mixins.RetrieveModelMixin,
    mixins.UpdateModelMixin,
    mixins.DestroyModelMixin,
    viewsets.GenericViewSet,
):
    serializer_class = ProjectSerializer

    def get_queryset(self):
        return (
            Project.objects.filter(owner=self.request.user)
            .select_related("repository")
            .order_by("-created_at")
        )

    def perform_create(self, serializer):
        settings_value = serializer.validated_data.get("scan_settings") or (
            services.clean_scan_settings({})
        )
        serializer.save(owner=self.request.user, scan_settings=settings_value)

    @action(detail=True, methods=["post"])
    def repository(self, request, pk=None):
        project = self.get_object()
        serializer = ConnectRepositorySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        if data["provider"] == "github":
            services.connect_github_repository(project, request.user, data["repository"])
        else:
            services.connect_local_benchmark(project, request.user, data["benchmark"])
        project.refresh_from_db()
        return Response(
            ProjectSerializer(project, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )

    @action(detail=True, methods=["get"], url_path="security-rules")
    def security_rules(self, request, pk=None):
        """Feature 19: the AI security memory learned for this project."""
        from findings.memory import RULE_FILES, render_block

        project = self.get_object()
        rules = list(project.security_rules.filter(active=True))
        return Response(
            {
                "rules": SecurityRuleSerializer(rules, many=True).data,
                "files": list(RULE_FILES),
                "preview": render_block(rules) if rules else "",
            }
        )


class SecurityRuleSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    key = serializers.CharField()
    category = serializers.CharField()
    cwe_id = serializers.CharField()
    title = serializers.CharField()
    rule = serializers.CharField()
    example = serializers.CharField()
    source_finding = serializers.IntegerField(source="source_finding_id", allow_null=True)
    updated_at = serializers.DateTimeField()


@api_view(["GET"])
def benchmarks(request):
    return Response(services.list_benchmarks())
