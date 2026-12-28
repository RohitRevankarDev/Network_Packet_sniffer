# capture/geo.py
import os
from geoip2.database import Reader

# Base dir is project root containing the 'geoip' folder
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'geoip', 'GeoLite2-City.mmdb')
_reader = None

def _get_reader():
    global _reader
    if _reader is None:
        _reader = Reader(DB_PATH)
    return _reader

def lookup_ip(ip):
    """
    Returns dict: {'lat': float or None, 'lon': float or None,
                   'country': str or '', 'city': str or '', 'org': ''}
    org is left empty (MaxMind City DB doesn't provide org); use external API if you need org.
    """
    try:
        reader = _get_reader()
        rec = reader.city(ip)
        lat = rec.location.latitude
        lon = rec.location.longitude
        country = rec.country.name or ''
        city = rec.city.name or ''
        return {
            'lat': float(lat) if lat is not None else None,
            'lon': float(lon) if lon is not None else None,
            'country': country,
            'city': city,
            'org': ''  # placeholder
        }
    except Exception:
        return {'lat': None, 'lon': None, 'country': '', 'city': '', 'org': ''}
