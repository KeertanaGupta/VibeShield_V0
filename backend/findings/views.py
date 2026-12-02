from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from agents import orchestrator
from findings.models import Finding
from findings.serializers import (
    FindingDetailSerializer,
    FindingSummarySerializer,
    ReviewSerializer,
)
from scans.models import Scan


class FindingViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    """GET /api/findings/ (latest scan of each project), GET /api/findings/{id}/ and
    POST /api/findings/{id}/review/ (owner only)."""

    serializer_class = FindingDetailSerializer

    def list(self, request):
        latest = (
            Scan.objects.filter(project__owner=request.user)
            .order_by("project_id", "-created_at")
            .distinct("project_id")
            .values_list("id", flat=True)
        )
        findings = (
            Finding.objects.filter(scan_id__in=list(latest))
            .select_related("scan__project")
            .order_by("-scan__created_at", "id")
        )
        return Response(FindingSummarySerializer(findings, many=True).data)

    def get_queryset(self):
        return Finding.objects.filter(scan__project__owner=self.request.user).prefetch_related(
            "evidence", "patches", "test_runs", "approvals__reviewer", "pull_requests"
        )

    @action(detail=True, methods=["post"])
    def review(self, request, pk=None):
        finding = self.get_object()
        serializer = ReviewSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            orchestrator.record_review(
                finding,
                request.user,
                serializer.validated_data["decision"],
                serializer.validated_data.get("comment", ""),
            )
        except ValueError as exc:
            raise ValidationError({"detail": str(exc)}) from exc
        finding.refresh_from_db()
        return Response(FindingDetailSerializer(finding).data, status=status.HTTP_201_CREATED)
