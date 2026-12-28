from django.shortcuts import render
from django.http import JsonResponse
from django.db.models import Count, Sum, Avg
from django.utils import timezone
from datetime import datetime, timedelta
from rest_framework.decorators import api_view
from rest_framework.response import Response
from .models import Packet
import json

def statistics_dashboard(request):
    """Statistics dashboard page"""
    return render(request, 'capture/statistics.html')

@api_view(['GET'])
def packet_statistics_api(request):
    """API endpoint for packet statistics (windowed by recency)"""
    
    # Window: default last 60 minutes; override with ?minutes=NN
    now = timezone.now()
    minutes = int(request.GET.get('minutes', 60))
    if minutes <= 0:
        minutes = 60
    since = now - timedelta(minutes=minutes)
    base_qs = Packet.objects.filter(timestamp__gte=since)

    # Basic counts (windowed)
    total_packets = base_qs.count()
    recent_packets = base_qs.count()
    packets_24h = Packet.objects.filter(timestamp__gte=now - timedelta(hours=24)).count()

    # Protocol breakdown (windowed)
    protocol_stats = base_qs.values('protocol').annotate(
        count=Count('id')
    ).order_by('-count')[:10]

    # Top source IPs (windowed)
    top_sources = base_qs.values('src_ip').annotate(
        count=Count('id'),
        total_bytes=Sum('length')
    ).order_by('-count')[:10]

    # Top destination IPs (windowed)
    top_destinations = base_qs.values('dst_ip').annotate(
        count=Count('id'),
        total_bytes=Sum('length')
    ).order_by('-count')[:10]

    # Port analysis (windowed)
    top_src_ports = base_qs.exclude(src_port=0).values('src_port').annotate(
        count=Count('id')
    ).order_by('-count')[:10]

    top_dst_ports = base_qs.exclude(dst_port=0).values('dst_port').annotate(
        count=Count('id')
    ).order_by('-count')[:10]

    # Hourly traffic (last up to 24 hours; still respects window via base_qs)
    hours = min(24, max(1, minutes // 60))
    hourly_data = []
    for i in range(hours):
        hour_start = now - timedelta(hours=i+1)
        hour_end = now - timedelta(hours=i)
        hour_qs = base_qs.filter(timestamp__gte=hour_start, timestamp__lt=hour_end)
        count = hour_qs.count()
        bytes_total = hour_qs.aggregate(total=Sum('length'))['total'] or 0
        hourly_data.append({
            'hour': hour_start.strftime('%H:00'),
            'packets': count,
            'bytes': bytes_total
        })

    # Packet size distribution (windowed)
    size_ranges = [
        (0, 64, 'Tiny (0-64)'),
        (65, 512, 'Small (65-512)'),
        (513, 1024, 'Medium (513-1024)'),
        (1025, 1500, 'Large (1025-1500)'),
        (1501, 9000, 'Jumbo (1501+)')
    ]
    size_distribution = []
    for min_size, max_size, label in size_ranges:
        if max_size == 9000:
            count = base_qs.filter(length__gte=min_size).count()
        else:
            count = base_qs.filter(length__gte=min_size, length__lte=max_size).count()
        size_distribution.append({'range': label, 'count': count})

    # Geographic data (windowed, if available)
    geo_stats = []
    if base_qs.filter(country__isnull=False).exists():
        geo_stats = base_qs.exclude(country='').values('country').annotate(
            count=Count('id')
        ).order_by('-count')[:15]

    # Traffic trends (packets per minute for last 60 minutes max)
    minutes_trend = min(60, minutes)
    minute_data = []
    for i in range(minutes_trend):
        minute_start = now - timedelta(minutes=i+1)
        minute_end = now - timedelta(minutes=i)
        count = base_qs.filter(timestamp__gte=minute_start, timestamp__lt=minute_end).count()
        minute_data.append({'minute': minute_start.strftime('%H:%M'), 'packets': count})

    # Additional real-time metrics
    unique_src_ips = base_qs.values('src_ip').distinct().count()
    unique_dst_ips = base_qs.values('dst_ip').distinct().count()
    
    # Calculate packets per second (estimate from last minute)
    last_minute = now - timedelta(minutes=1)
    last_minute_packets = base_qs.filter(timestamp__gte=last_minute).count()
    packets_per_second = last_minute_packets / 60.0 if last_minute_packets > 0 else 0
    
    # Security analysis
    suspicious_ports = [23, 135, 139, 445, 1433, 3389, 5900, 6667]
    suspicious_activity = base_qs.filter(dst_port__in=suspicious_ports).count()
    
    return Response({
        'summary': {
            'total_packets': total_packets,
            'recent_packets': recent_packets,
            'packets_24h': packets_24h,
            'avg_packet_size': base_qs.aggregate(avg=Avg('length'))['avg'] or 0,
            'total_bytes': base_qs.aggregate(total=Sum('length'))['total'] or 0,
            'unique_src_ips': unique_src_ips,
            'unique_dst_ips': unique_dst_ips,
            'packets_per_second': round(packets_per_second, 2),
            'suspicious_activity': suspicious_activity,
        },
        'protocols': list(protocol_stats),
        'top_sources': list(top_sources),
        'top_destinations': list(top_destinations),
        'top_src_ports': list(top_src_ports),
        'top_dst_ports': list(top_dst_ports),
        'hourly_traffic': list(reversed(hourly_data)),
        'size_distribution': size_distribution,
        'geographic': list(geo_stats),
        'minute_trend': list(reversed(minute_data)),
    })
