from django.contrib import admin
from django.urls import path, include
from django.views.generic import RedirectView

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("capture.urls")),   # capture app routes (Home, Packets, Map, Stats)
    path("anomly/", include("anomly.urls")),  # anomaly detection dashboard and APIs
]
