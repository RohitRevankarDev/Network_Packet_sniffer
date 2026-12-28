from django.urls import re_path
from .consumers import LivePacketConsumer

websocket_urlpatterns = [
    re_path(r"ws/live/packets/$", LivePacketConsumer.as_asgi()),
]
