from rest_framework.routers import DefaultRouter

from scans.views import ScanViewSet

router = DefaultRouter()
router.register("scans", ScanViewSet, basename="scan")

urlpatterns = router.urls
