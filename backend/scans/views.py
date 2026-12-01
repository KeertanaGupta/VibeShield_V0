from django.http import HttpResponse, JsonResponse
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from scans import services
from scans.models import Scan
from scans.serializers import (
    AgentTaskSerializer,
    FindingListSerializer,
    ScanCreateSerializer,
    ScanSerializer,
    ToolExecutionSerializer,
    TransitionSerializer,
)
from tools.models import ToolExecution


class ScanViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    """POST /api/scans/ creates a scan; the rest is read-only plus cancel."""

    serializer_class = ScanSerializer

    def get_queryset(self):
        queryset = Scan.objects.filter(project__owner=self.request.user).select_related(
            "project", "repository"
        )
        project = self.request.query_params.get("project")
        if project:
            queryset = queryset.filter(project_id=project)
        return queryset

    def create(self, request):
        serializer = ScanCreateSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        scan = services.create_scan(request.user, serializer.validated_data["project"])
        return Response(ScanSerializer(scan).data, status=status.HTTP_201_CREATED)

    @action(detail=True, methods=["post"])
    def cancel(self, request, pk=None):
        scan = services.cancel(self.get_object(), request.user)
        return Response(ScanSerializer(scan).data)

    @action(detail=True, methods=["get"])
    def tasks(self, request, pk=None):
        scan = self.get_object()
        tasks = scan.tasks.select_related("agent").prefetch_related("runs")
        return Response(AgentTaskSerializer(tasks, many=True).data)

    @action(detail=True, methods=["get"])
    def findings(self, request, pk=None):
        scan = self.get_object()
        return Response(FindingListSerializer(scan.findings.order_by("id"), many=True).data)

    @action(detail=True, methods=["get"])
    def audit(self, request, pk=None):
        scan = self.get_object()
        executions = ToolExecution.objects.filter(agent_task__scan=scan).order_by("created_at")
        return Response(
            {
                "transitions": TransitionSerializer(scan.transitions.all(), many=True).data,
                "tool_executions": ToolExecutionSerializer(executions, many=True).data,
            }
        )

    @action(detail=True, methods=["get"])
    def report(self, request, pk=None):
        """Feature 17: ?output=html (default) | pdf | json  (`format` is reserved by DRF)."""
        from findings.report import build_report, render_html, render_pdf

        scan = self.get_object()
        report = build_report(scan)
        fmt = request.query_params.get("output", "html")
        name = f"vibeshield-scan-{scan.pk}"
        if fmt == "json":
            response = JsonResponse(report, json_dumps_params={"indent": 2})
        elif fmt == "pdf":
            response = HttpResponse(render_pdf(report), content_type="application/pdf")
            response["Content-Disposition"] = f'attachment; filename="{name}.pdf"'
            return response
        else:
            response = HttpResponse(render_html(report), content_type="text/html; charset=utf-8")
        if request.query_params.get("download"):
            response["Content-Disposition"] = f'attachment; filename="{name}.{fmt}"'
        return response
