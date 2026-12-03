from django.urls import path
from rest_framework.routers import DefaultRouter

from projects import auth_views
from projects.views import ProjectViewSet, benchmarks

router = DefaultRouter()
router.register("projects", ProjectViewSet, basename="project")

urlpatterns = [
    path("auth/csrf/", auth_views.CsrfView.as_view()),
    path("auth/signup/", auth_views.SignupView.as_view()),
    path("auth/login/", auth_views.LoginView.as_view()),
    path("auth/logout/", auth_views.LogoutView.as_view()),
    path("auth/me/", auth_views.MeView.as_view()),
    path("auth/github-token/", auth_views.GitHubTokenView.as_view()),
    path("benchmarks/", benchmarks),
    *router.urls,
]
