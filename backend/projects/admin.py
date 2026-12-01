from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from projects.models import Project, Repository, User


@admin.register(User)
class VibeShieldUserAdmin(UserAdmin):
    fieldsets = UserAdmin.fieldsets + (("GitHub", {"fields": ("github_username",)}),)


admin.site.register(Project)
admin.site.register(Repository)
