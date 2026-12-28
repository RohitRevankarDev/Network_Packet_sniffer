from django.urls import path
from .views import IngestPacketView, StartSnifferView, StopSnifferView, SnifferStatusView
from django.views.generic import TemplateView
from django.urls import path
from . import views
from . import views_stats

urlpatterns = [
    path("", TemplateView.as_view(template_name="home.html"), name="home"),
    path("packets/", TemplateView.as_view(template_name="packets.html"), name="packets"),
    path("map/", views.map_view, name="map_view"),
    path("stats/", views_stats.statistics_dashboard, name="statistics"),
    
    # sniffer control endpoints
    path("api/ingest/packet/", IngestPacketView.as_view(), name="ingest-packet"),
    path("api/sniffer/start/", StartSnifferView.as_view(), name="sniffer-start"),
    path("api/sniffer/stop/", StopSnifferView.as_view(), name="sniffer-stop"),
    path("api/sniffer/status/", SnifferStatusView.as_view(), name="sniffer-status"),
    path('api/packets/geo/', views.recent_packets_geo, name='recent_packets_geo'),
    path("api/packet-statistics/", views_stats.packet_statistics_api, name="packet_statistics_api"),
]
