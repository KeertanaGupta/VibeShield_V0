from django.contrib import admin
from django.urls import include, path

from vibeshield.health import health

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/health/", health, name="health"),
    path("api/", include("projects.urls")),
    path("api/", include("scans.urls")),
    path("api/", include("findings.urls")),
]
