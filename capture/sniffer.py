# capture/sniffer.py
import threading
import time
from datetime import datetime

# scapy imports
try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, Raw
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

# internal state
_stop_event = None
_sniffer_thread = None
_lock = threading.Lock()

def _process_pkt(pkt):
    """Extract safe fields from scapy packet and broadcast/save via Django ORM."""
    try:
        from .models import Packet
        from django.db import transaction
        from asgiref.sync import async_to_sync
        from channels.layers import get_channel_layer

        ip_layer = None
        ip_version = None
        if pkt.haslayer(IP):
            ip_layer = pkt.getlayer(IP)
            ip_version = 4
        elif pkt.haslayer(IPv6):
            ip_layer = pkt.getlayer(IPv6)
            ip_version = 6
        else:
            return

        src = getattr(ip_layer, "src", "")
        dst = getattr(ip_layer, "dst", "")
        ttl = getattr(ip_layer, "ttl", None)

        proto = ""
        src_port = None
        dst_port = None
        tcp_flags = ""
        if pkt.haslayer(TCP):
            tcp = pkt.getlayer(TCP)
            src_port = getattr(tcp, "sport", None)
            dst_port = getattr(tcp, "dport", None)
            proto = "TCP"
            try:
                tcp_flags = str(tcp.sprintf("%flags%"))
            except Exception:
                tcp_flags = ""
        elif pkt.haslayer(UDP):
            udp = pkt.getlayer(UDP)
            src_port = getattr(udp, "sport", None)
            dst_port = getattr(udp, "dport", None)
            proto = "UDP"
        else:
            proto = str(getattr(ip_layer, "proto", "") or "")

        length = len(pkt)
        summary = pkt.summary()

        payload_preview = ""
        if pkt.haslayer(Raw):
            raw = bytes(pkt.getlayer(Raw).load)
            try:
                s = raw.decode("utf-8", errors="replace")
            except Exception:
                s = raw.hex()
            payload_preview = (s[:180] + "...") if len(s) > 180 else s

        # optional GeoLite lookup for src IP
        lat = None
        lon = None
        country = None
        city = None
        is_blacklisted = False
        try:
            from .geo import lookup_ip
            from .blacklist import is_country_blacklisted
            if src:
                geo = lookup_ip(src)
                if isinstance(geo, dict):
                    lat = geo.get('lat')
                    lon = geo.get('lon')
                    country = geo.get('country') or None
                    city = geo.get('city') or None
                    is_blacklisted = is_country_blacklisted(country)
        except Exception:
            pass

        # save to DB and broadcast
        with transaction.atomic():
            p = Packet.objects.create(
                src_ip=src,
                dst_ip=dst,
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto,
                length=length,
                summary=summary,
                ttl=ttl,
                ip_version=ip_version,
                tcp_flags=tcp_flags,
                payload_preview=payload_preview,
                lat=lat,
                lon=lon,
                country=country,
                city=city,
                is_blacklisted=is_blacklisted,
            )

            # broadcast to channels group
            channel_layer = get_channel_layer()
            payload = {
                "type": "new.packet",
                "packet": {
                    "id": str(p.id),
                    "timestamp": p.timestamp.isoformat(),
                    "src_ip": p.src_ip,
                    "dst_ip": p.dst_ip,
                    "src_port": p.src_port,
                    "dst_port": p.dst_port,
                    "protocol": p.protocol,
                    "length": p.length,
                    "summary": p.summary,
                    "ttl": p.ttl,
                    "ip_version": p.ip_version,
                    "tcp_flags": p.tcp_flags,
                    "payload_preview": p.payload_preview,
                    "country": p.country,
                    "organization": p.organization,
                },
            }
            async_to_sync(channel_layer.group_send)("live_packets", payload)
            # debug log
            print("sniffer: broadcasted packet id", p.id)

    except Exception as e:
        try:
            print("sniffer: process error:", repr(e))
        except Exception:
            pass

def _sniff_loop(iface=None):
    """Looped sniffing so we can exit quickly when stop event is set."""
    if not SCAPY_AVAILABLE:
        print("Scapy not available — sniffer not running.")
        return
    global _stop_event
    print("Sniffer started on iface:", iface)
    try:
        # keep calling sniff for small batches so we can check stop flag frequently
        while not (_stop_event and _stop_event.is_set()):
            try:
                # sniff a single packet or timeout after 1s (non-blocking-ish)
                sniff(iface=iface, prn=_process_pkt, store=False, count=1, timeout=1)
            except Exception as inner:
                # show error but keep running; often harmless (permissions, empty read, etc)
                print("sniffer: sniff error:", repr(inner))
                time.sleep(0.2)
    finally:
        print("Sniffer loop exiting (iface: {})".format(iface))

def start_sniffer(interface=None):
    global _stop_event, _sniffer_thread
    with _lock:
        if _sniffer_thread and _sniffer_thread.is_alive():
            return False, "Sniffer already running"
        if not SCAPY_AVAILABLE:
            return False, "Scapy not available"
        _stop_event = threading.Event()
        _sniffer_thread = threading.Thread(target=_sniff_loop, args=(interface,), daemon=True)
        _sniffer_thread.start()
        # small wait for thread startup
        time.sleep(0.1)
        return True, "Sniffer started"

def stop_sniffer():
    global _stop_event, _sniffer_thread
    with _lock:
        if not _sniffer_thread or not _sniffer_thread.is_alive():
            return False, "Sniffer not running"
        # signal to stop
        if _stop_event:
            _stop_event.set()
        # wait for the thread to exit
        _sniffer_thread.join(timeout=3)
        # clear references safely
        _sniffer_thread = None
        _stop_event = None
        return True, "Sniffer stopped"

def sniffer_status():
    return bool(_sniffer_thread and _sniffer_thread.is_alive())
