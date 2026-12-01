from django.contrib import admin

from tools.models import Tool, ToolExecution


@admin.register(Tool)
class ToolAdmin(admin.ModelAdmin):
    list_display = ("name", "category", "enabled", "requires_approval", "timeout_seconds")
    list_filter = ("category", "enabled", "requires_approval")


@admin.register(ToolExecution)
class ToolExecutionAdmin(admin.ModelAdmin):
    """The audit trail is append-only: viewable, never editable or deletable from the admin."""

    list_display = (
        "id",
        "created_at",
        "caller",
        "tool_name",
        "status",
        "duration_ms",
        "agent_task",
    )
    list_filter = ("status", "caller", "tool_name")
    search_fields = ("tool_name", "denial_reason")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
