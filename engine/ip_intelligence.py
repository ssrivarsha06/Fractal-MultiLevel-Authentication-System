"""
engine/ip_intelligence.py
═══════════════════════════════════════════════════════════════════════════════
Automatic context detection — zero user interaction required.

Collects and analyses:
  1. IP address          — extracted from Flask request headers
  2. Geo-location        — derived from IP via ip-api.com (free, no key needed)
                           Falls back to offline subnet heuristics if offline
  3. Device fingerprint  — built from User-Agent + Accept-Language + headers
  4. VPN/Proxy detection — checks known datacenter IP ranges + headers
  5. Time-zone anomaly   — compares claimed TZ (from browser) vs IP geo TZ
  6. Login velocity      — rapid successive logins from different IPs

All data is stored per-user in the database.
On next login, current signals are compared against registered baseline.
"""

import hashlib
import json
import math
import re
import socket
import time
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Tuple
import urllib.request
import urllib.error


# ══════════════════════════════════════════════════════════════════════════════
# IP EXTRACTION
# ══════════════════════════════════════════════════════════════════════════════

def get_real_ip(request) -> str:
    """
    Extract the real client IP, respecting proxy headers.
    Priority: X-Forwarded-For → X-Real-IP → CF-Connecting-IP → remote_addr
    """
    # Cloudflare
    cf = request.headers.get('CF-Connecting-IP', '').strip()
    if cf and _is_valid_ip(cf):
        return cf

    # Standard proxy forwarding
    xff = request.headers.get('X-Forwarded-For', '')
    if xff:
        # Take leftmost (original client), strip port
        ip = xff.split(',')[0].strip().split(':')[0]
        if _is_valid_ip(ip):
            return ip

    xri = request.headers.get('X-Real-IP', '').strip()
    if xri and _is_valid_ip(xri):
        return xri

    return request.remote_addr or '127.0.0.1'


def _is_valid_ip(ip: str) -> bool:
    try:
        parts = ip.split('.')
        if len(parts) == 4:
            return all(0 <= int(p) <= 255 for p in parts)
        # IPv6 basic check
        return ':' in ip and len(ip) > 4
    except Exception:
        return False


def is_loopback(ip: str) -> bool:
    return ip in ('127.0.0.1', '::1', 'localhost') or ip.startswith('192.168.') or ip.startswith('10.')


# ══════════════════════════════════════════════════════════════════════════════
# GEO-LOCATION
# ══════════════════════════════════════════════════════════════════════════════

_GEO_CACHE: Dict[str, Dict] = {}   # in-memory geo cache (session-scoped)
_GEO_CACHE_TTL = 3600              # 1 hour


def geolocate_ip(ip: str) -> Dict[str, Any]:
    """
    Returns geo data for an IP address.
    Uses ip-api.com (free, 45 req/min, no API key needed).
    Falls back to safe defaults if network unavailable.
    """
    if ip in _GEO_CACHE:
        cached = _GEO_CACHE[ip]
        if time.time() - cached.get('_ts', 0) < _GEO_CACHE_TTL:
            return cached

    # Local/private IPs — return a local placeholder
    if is_loopback(ip):
        result = _local_geo()
        _GEO_CACHE[ip] = result
        return result

    try:
        url = f'http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,regionName,city,lat,lon,timezone,isp,org,as,proxy,hosting,query'
        req = urllib.request.Request(url, headers={'User-Agent': 'FractalAuth/2.0'})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode())

        if data.get('status') == 'success':
            result = {
                'ip':           data.get('query', ip),
                'country':      data.get('country', 'Unknown'),
                'country_code': data.get('countryCode', 'XX'),
                'region':       data.get('regionName', ''),
                'city':         data.get('city', ''),
                'latitude':     data.get('lat', 0.0),
                'longitude':    data.get('lon', 0.0),
                'timezone':     data.get('timezone', ''),
                'isp':          data.get('isp', ''),
                'org':          data.get('org', ''),
                'is_proxy':     bool(data.get('proxy', False)),
                'is_hosting':   bool(data.get('hosting', False)),
                'source':       'ip-api.com',
                '_ts':          time.time(),
            }
        else:
            result = _fallback_geo(ip)

    except Exception:
        result = _fallback_geo(ip)

    _GEO_CACHE[ip] = result
    return result


def _local_geo() -> Dict[str, Any]:
    return {
        'ip': '127.0.0.1', 'country': 'Local', 'country_code': 'LO',
        'region': 'localhost', 'city': 'localhost',
        'latitude': 0.0, 'longitude': 0.0, 'timezone': 'UTC',
        'isp': 'Local', 'org': 'Local',
        'is_proxy': False, 'is_hosting': False,
        'source': 'local', '_ts': time.time(),
    }


def _fallback_geo(ip: str) -> Dict[str, Any]:
    """Offline fallback — derives rough region from first octet."""
    try:
        first = int(ip.split('.')[0])
    except Exception:
        first = 0
    region = 'Asia' if first < 100 else 'Europe' if first < 150 else 'Americas'
    return {
        'ip': ip, 'country': 'Unknown', 'country_code': 'XX',
        'region': region, 'city': 'Unknown',
        'latitude': 0.0, 'longitude': 0.0, 'timezone': 'UTC',
        'isp': 'Unknown', 'org': 'Unknown',
        'is_proxy': False, 'is_hosting': False,
        'source': 'fallback', '_ts': time.time(),
    }


def geo_distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Haversine distance between two geographic coordinates."""
    R = 6371.0
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (math.sin(dlat/2)**2
         + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2))
         * math.sin(dlon/2)**2)
    return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


# ══════════════════════════════════════════════════════════════════════════════
# DEVICE FINGERPRINTING
# ══════════════════════════════════════════════════════════════════════════════

def build_device_fingerprint(request) -> Dict[str, Any]:
    """
    Build a device fingerprint from HTTP headers.
    Does NOT require any user interaction — all from request headers.

    Stable signals (don't change per-session):
      User-Agent, Accept-Language, Accept-Encoding, platform hints

    Returns both a fingerprint dict and a stable hash ID.
    """
    ua      = request.headers.get('User-Agent', '')
    lang    = request.headers.get('Accept-Language', '')
    enc     = request.headers.get('Accept-Encoding', '')
    accept  = request.headers.get('Accept', '')
    dnt     = request.headers.get('DNT', '')
    sec_ua  = request.headers.get('Sec-CH-UA', '')           # Chrome hint
    sec_plat= request.headers.get('Sec-CH-UA-Platform', '')  # OS hint
    sec_mob = request.headers.get('Sec-CH-UA-Mobile', '')    # mobile hint

    # Parse browser + OS from User-Agent
    browser, os_name = _parse_ua(ua)

    # Build canonical fingerprint string
    canonical = f"{ua}|{lang}|{enc}|{sec_plat}|{sec_mob}"
    fp_hash   = hashlib.sha256(canonical.encode()).hexdigest()[:16]

    # Partial hash for "fuzzy" matching (allows minor UA updates)
    # Uses only stable parts: browser family + OS + language
    stable_parts = f"{browser}|{os_name}|{lang.split(',')[0]}"
    stable_hash  = hashlib.sha256(stable_parts.encode()).hexdigest()[:8]

    return {
        'fingerprint_id': fp_hash,
        'stable_id':      stable_hash,     # used for device matching
        'browser':        browser,
        'os':             os_name,
        'language':       lang.split(',')[0] if lang else '',
        'is_mobile':      sec_mob == '?1' or 'Mobile' in ua,
        'user_agent':     ua[:120],
        'sec_platform':   sec_plat.strip('"'),
    }


def _parse_ua(ua: str) -> Tuple[str, str]:
    """Extract browser family and OS from User-Agent string."""
    browser = 'Unknown'
    os_name = 'Unknown'

    # Browser detection (order matters — more specific first)
    ua_lower = ua.lower()
    if 'edg/' in ua_lower or 'edge/' in ua_lower:
        browser = 'Edge'
    elif 'opr/' in ua_lower or 'opera' in ua_lower:
        browser = 'Opera'
    elif 'chrome/' in ua_lower and 'chromium' not in ua_lower:
        browser = 'Chrome'
    elif 'firefox/' in ua_lower:
        browser = 'Firefox'
    elif 'safari/' in ua_lower and 'chrome' not in ua_lower:
        browser = 'Safari'
    elif 'curl' in ua_lower:
        browser = 'curl'

    # OS detection
    if 'windows' in ua_lower:
        os_name = 'Windows'
    elif 'android' in ua_lower:
        os_name = 'Android'
    elif 'iphone' in ua_lower or 'ipad' in ua_lower:
        os_name = 'iOS'
    elif 'mac os' in ua_lower or 'macos' in ua_lower:
        os_name = 'macOS'
    elif 'linux' in ua_lower:
        os_name = 'Linux'

    return browser, os_name


def is_same_device(stored_stable_id: str, current_stable_id: str) -> bool:
    """True if the stable device ID matches (exact or very close)."""
    return stored_stable_id == current_stable_id


# ══════════════════════════════════════════════════════════════════════════════
# VPN / PROXY DETECTION
# ══════════════════════════════════════════════════════════════════════════════

# Known datacenter/VPN ASN keywords
VPN_ORG_KEYWORDS = [
    'vpn', 'proxy', 'tor', 'hosting', 'datacenter', 'data center',
    'digitalocean', 'linode', 'vultr', 'ovh', 'hetzner', 'amazon',
    'google cloud', 'microsoft azure', 'cloudflare', 'fastly',
    'mullvad', 'nordvpn', 'expressvpn', 'surfshark', 'private internet',
]


def detect_vpn_proxy(geo_data: Dict) -> Dict[str, Any]:
    """
    Detect VPN/proxy usage from geo data and org/ISP info.
    Returns risk signals with confidence scores.
    """
    signals = {}

    # ip-api.com provides direct proxy/hosting flags
    if geo_data.get('is_proxy'):
        signals['proxy_flag'] = 0.90
    if geo_data.get('is_hosting'):
        signals['hosting_flag'] = 0.70

    # Check org/ISP name for known VPN/datacenter keywords
    org = (geo_data.get('org', '') + ' ' + geo_data.get('isp', '')).lower()
    matched = [kw for kw in VPN_ORG_KEYWORDS if kw in org]
    if matched:
        signals['datacenter_isp'] = min(0.85, 0.3 * len(matched))

    vpn_score = max(signals.values()) if signals else 0.0

    return {
        'is_vpn_likely': vpn_score >= 0.5,
        'vpn_score':     round(vpn_score, 3),
        'signals':       signals,
    }


# ══════════════════════════════════════════════════════════════════════════════
# VELOCITY CHECK
# ══════════════════════════════════════════════════════════════════════════════

_LOGIN_TIMESTAMPS: Dict[str, list] = {}   # user_id → [timestamps]


def check_login_velocity(user_id: str, ip: str) -> Dict[str, Any]:
    """
    Detects rapid successive logins — potential credential stuffing or
    session hijacking.
    Flags if > 3 logins within 5 minutes from different IPs.
    """
    now = time.time()
    key = user_id
    history = _LOGIN_TIMESTAMPS.get(key, [])

    # Prune entries older than 10 minutes
    history = [(ts, recorded_ip) for ts, recorded_ip in history if now - ts < 600]

    # Current attempt
    history.append((now, ip))
    _LOGIN_TIMESTAMPS[key] = history

    # Count logins in last 5 minutes
    recent = [(ts, rip) for ts, rip in history if now - ts < 300]
    unique_ips = len(set(rip for _, rip in recent))
    count = len(recent)

    velocity_score = 0.0
    if count >= 5:
        velocity_score = 0.8
    elif count >= 3 and unique_ips >= 2:
        velocity_score = 0.6
    elif count >= 3:
        velocity_score = 0.2

    return {
        'logins_5min':    count,
        'unique_ips_5min': unique_ips,
        'velocity_score':  round(velocity_score, 3),
        'flagged':         velocity_score >= 0.5,
    }


# ══════════════════════════════════════════════════════════════════════════════
# MAIN CONTEXT BUILDER — called automatically on every login
# ══════════════════════════════════════════════════════════════════════════════

def build_login_context(request, user: Dict, browser_tz: str = '') -> Dict[str, Any]:
    """
    Fully automatic context analysis — called at Level 1 login.
    No user interaction needed.

    Returns a complete context dict ready for the risk engine.
    """
    ip        = get_real_ip(request)
    geo       = geolocate_ip(ip)
    device_fp = build_device_fingerprint(request)
    vpn_info  = detect_vpn_proxy(geo)
    velocity  = check_login_velocity(user.get('id', ''), ip)
    now_utc   = datetime.now(timezone.utc)

    # ── Device comparison ─────────────────────────────────────────────────────
    stored_device = user.get('registered_device_id', '')
    device_match  = (is_same_device(stored_device, device_fp['stable_id'])
                     if stored_device else None)  # None = first login (registration)

    # ── Geo comparison ────────────────────────────────────────────────────────
    stored_geo_json = user.get('registered_geo', '{}')
    try:
        stored_geo = json.loads(stored_geo_json) if stored_geo_json else {}
    except Exception:
        stored_geo = {}

    geo_changed    = False
    distance_km    = 0.0
    country_changed= False

    if stored_geo.get('latitude') and geo.get('latitude'):
        distance_km = geo_distance_km(
            stored_geo['latitude'],  stored_geo['longitude'],
            geo['latitude'],         geo['longitude']
        )
        geo_changed     = distance_km > 200    # >200km = likely different city/region
        country_changed = stored_geo.get('country_code') != geo.get('country_code')

    # ── Timezone check ────────────────────────────────────────────────────────
    ip_tz = geo.get('timezone', '')
    tz_mismatch = (bool(browser_tz) and bool(ip_tz)
                   and _tz_offset_diff(browser_tz, ip_tz) > 2)   # >2hr offset gap

    # ── Impossible travel ────────────────────────────────────────────────────
    # If user logged in < 2hrs ago from a location that's > 1000km away
    impossible_travel = False
    last_login_geo_json = user.get('last_login_geo', '{}')
    last_login_ts       = user.get('last_login', '')
    if last_login_geo_json and last_login_ts:
        try:
            llg = json.loads(last_login_geo_json)
            d   = geo_distance_km(llg.get('latitude', 0), llg.get('longitude', 0),
                                   geo.get('latitude', 0),  geo.get('longitude', 0))
            from datetime import timedelta
            last_dt = datetime.fromisoformat(last_login_ts.replace('Z', '+00:00'))
            hrs_since = (now_utc - last_dt.replace(tzinfo=timezone.utc)).total_seconds() / 3600
            if d > 1000 and hrs_since < 2:
                impossible_travel = True
        except Exception:
            pass

    return {
        # Raw data
        'ip':                ip,
        'geo':               geo,
        'device_fingerprint': device_fp,
        'vpn_info':          vpn_info,
        'velocity':          velocity,

        # Derived signals (used by risk engine)
        'device_new':        device_match is False,
        'device_first_time': device_match is None,
        'location_changed':  geo_changed,
        'country_changed':   country_changed,
        'distance_km':       round(distance_km, 1),
        'tz_mismatch':       tz_mismatch,
        'impossible_travel': impossible_travel,
        'is_vpn':            vpn_info['is_vpn_likely'],
        'velocity_flagged':  velocity['flagged'],
        'hour_utc':          now_utc.hour,

        # For display
        'display': {
            'ip':       ip,
            'location': f"{geo.get('city','')} {geo.get('country_code','')}".strip() or 'Unknown',
            'country':  geo.get('country', 'Unknown'),
            'browser':  device_fp['browser'],
            'os':       device_fp['os'],
            'device_status': ('Recognised' if device_match
                              else 'New device' if device_match is False
                              else 'First login'),
            'distance_km': round(distance_km, 0),
        }
    }


def _tz_offset_diff(tz1_name: str, tz2_name: str) -> float:
    """Rough timezone offset difference in hours from timezone names."""
    tz_offsets = {
        'UTC': 0, 'GMT': 0,
        'Europe/London': 0, 'Europe/Paris': 1, 'Europe/Berlin': 1,
        'Europe/Moscow': 3, 'Asia/Dubai': 4, 'Asia/Karachi': 5,
        'Asia/Kolkata': 5.5, 'Asia/Bangkok': 7, 'Asia/Singapore': 8,
        'Asia/Tokyo': 9, 'Australia/Sydney': 10,
        'America/New_York': -5, 'America/Chicago': -6,
        'America/Denver': -7, 'America/Los_Angeles': -8,
        'America/Sao_Paulo': -3, 'Pacific/Auckland': 12,
    }
    o1 = tz_offsets.get(tz1_name, 0)
    o2 = tz_offsets.get(tz2_name, 0)
    return abs(o1 - o2)


# ══════════════════════════════════════════════════════════════════════════════
# REGISTRATION — store baseline signals
# ══════════════════════════════════════════════════════════════════════════════

def extract_registration_baseline(request, browser_tz: str = '') -> Dict[str, str]:
    """
    Called during registration to record baseline device + geo.
    Returns fields to store in the users table.
    """
    ip        = get_real_ip(request)
    geo       = geolocate_ip(ip)
    device_fp = build_device_fingerprint(request)

    return {
        'registered_device_id':  device_fp['stable_id'],
        'registered_geo':        json.dumps({
            'country':      geo.get('country', ''),
            'country_code': geo.get('country_code', ''),
            'latitude':     geo.get('latitude', 0),
            'longitude':    geo.get('longitude', 0),
            'timezone':     geo.get('timezone', ''),
            'city':         geo.get('city', ''),
        }),
        'registered_ip_hash':    hashlib.sha256(ip.encode()).hexdigest()[:16],
    }
