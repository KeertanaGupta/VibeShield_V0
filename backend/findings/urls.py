from rest_framework.routers import DefaultRouter

from findings.views import FindingViewSet

router = DefaultRouter()
router.register("findings", FindingViewSet, basename="finding")

urlpatterns = router.urls
