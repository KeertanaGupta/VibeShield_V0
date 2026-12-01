from django.contrib import admin

from agents.models import Agent, AgentRun, AgentTask, StateTransition

admin.site.register(Agent)
admin.site.register(AgentRun)
admin.site.register(AgentTask)


@admin.register(StateTransition)
class StateTransitionAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "created_at",
        "scan",
        "object_type",
        "object_id",
        "from_state",
        "to_state",
        "actor",
    )
    list_filter = ("object_type", "to_state")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
