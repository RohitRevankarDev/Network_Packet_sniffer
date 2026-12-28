from django.shortcuts import render
import requests


from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from .serializers import PacketSerializer
from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status


# capture/views.py
import requests
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from .serializers import PacketSerializer

class IngestPacketView(APIView):
    def post(self, request, format=None):
        data = request.data.copy()
        src_ip = data.get("src_ip")
        dst_ip = data.get("dst_ip")
        
        # Try to geolocate source IP first, then destination IP if source doesn't have coordinates
        for ip in [src_ip, dst_ip]:
            if ip:
                try:
                    # Use local GeoLite lookup for consistency
                    from .geo import lookup_ip
                    from .blacklist import is_country_blacklisted
                    info = lookup_ip(ip)
                    if isinstance(info, dict) and info.get("lat") is not None and info.get("lon") is not None:
                        data["lat"] = info.get("lat")
                        data["lon"] = info.get("lon")
                        data["city"] = info.get("city") or ""
                        country = info.get("country")
                        data["country"] = country
                        data["is_blacklisted"] = is_country_blacklisted(country)
                        break  # Found valid coordinates, stop trying
                except Exception:
                    # on failure, continue to next IP
                    continue
        
        # If no valid coordinates found, ensure fields are properly set
        if data.get("lat") is None or data.get("lon") is None:
            data["lat"] = None
            data["lon"] = None
            data["city"] = ""
            data["country"] = ""
            data["is_blacklisted"] = False

        serializer = PacketSerializer(data=data)
        if serializer.is_valid():
            packet = serializer.save()
            # broadcast via channels as you already do...
            payload = {
                "type": "new.packet",
                "packet": {
                    "id": str(packet.id),
                    "timestamp": packet.timestamp.isoformat(),
                    "src_ip": packet.src_ip,
                    "dst_ip": packet.dst_ip,
                    "src_port": packet.src_port,
                    "dst_port": packet.dst_port,
                    "protocol": packet.protocol,
                    "length": packet.length,
                    "summary": packet.summary,
                    "lat": packet.lat,
                    "lon": packet.lon,
                    "city": packet.city,
                    # include other fields you need...
                },
            }
            from asgiref.sync import async_to_sync
            from channels.layers import get_channel_layer
            channel_layer = get_channel_layer()
            async_to_sync(channel_layer.group_send)("live_packets", payload)

            return Response(serializer.data, status=status.HTTP_201_CREATED)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


# sniffer control views
from . import sniffer  # local module we added

class StartSnifferView(APIView):
    def post(self, request, format=None):
        iface = request.data.get("interface")

        # Stop any running sniffer first (safe no-op if not running)
        try:
            sniffer.stop_sniffer()
        except Exception:
            # don't fail startup if stop had an issue
            pass

        ok, msg = sniffer.start_sniffer(interface=iface)
        if ok:
            return Response({"status": "started", "message": msg})
        return Response({"status": "error", "message": msg}, status=status.HTTP_400_BAD_REQUEST)

class StopSnifferView(APIView):
    def post(self, request, format=None):
        ok, msg = sniffer.stop_sniffer()
        if ok:
            return Response({"status": "stopped", "message": msg})
        return Response({"status": "error", "message": msg}, status=status.HTTP_400_BAD_REQUEST)

class SnifferStatusView(APIView):
    def get(self, request, format=None):
        running = sniffer.sniffer_status()
        return Response({"running": running})

# capture/views.py (append)
from rest_framework.decorators import api_view
from .models import Packet
from django.utils import timezone
from datetime import timedelta

@api_view(['GET'])
def recent_packets_geo(request):
    """
    Returns recent packets that have latitude+longitude
    ?limit parameter optional for pagination (default 5000)
    """
    limit = int(request.GET.get('limit', 5000))
    minutes = int(request.GET.get('minutes', 2))    

    from django.utils import timezone
    from datetime import timedelta

    since = timezone.now() - timedelta(minutes=minutes)

    qs = Packet.objects.filter(
        lat__isnull=False,
        lon__isnull=False,
        timestamp__gte=since        
    ).order_by('-timestamp')[:limit]


    data = [{
        "id": str(p.id),
        "timestamp": p.timestamp.isoformat(),
        "src_ip": p.src_ip,
        "dst_ip": p.dst_ip,
        "src_port": p.src_port,
        "dst_port": p.dst_port,
        "protocol": p.protocol,
        "length": p.length,
        "lat": p.lat,
        "lon": p.lon,
        "city": p.city,
        "country": p.country,
        "is_blacklisted": p.is_blacklisted,
    } for p in qs]
    return Response(data)

# capture/views.py
from django.shortcuts import render

def map_view(request):
    # optionally accept ?ip=1.2.3.4 to focus one IP
    ip = request.GET.get('ip')
    return render(request, 'capture/map.html', {'focus_ip': ip})

