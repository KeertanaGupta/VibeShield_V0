from django.contrib import admin

from agents.models import Agent, AgentRun, AgentTask

admin.site.register(Agent)
admin.site.register(AgentRun)
admin.site.register(AgentTask)
