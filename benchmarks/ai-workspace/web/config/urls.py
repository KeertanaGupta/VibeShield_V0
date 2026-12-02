from django.urls import include, path

from orders import views

urlpatterns = [
    path("", views.health),
    path("accounts/", include("django.contrib.auth.urls")),
    path("api/orders/", views.order_list),
    path("api/orders/<int:pk>/", views.order_detail),
]
