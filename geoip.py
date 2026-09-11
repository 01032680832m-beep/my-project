import json
import threading
import time
import ipaddress
import urllib.request

# ============================================================
# geoip.py
# FIX #9: GeoIP worker يشتغل في الخلفية، الـ Dashboard يقرا الـ cache فورًا
# FIX #10: HTTPS فقط (ip-api.com بيدعم HTTPS في paid plan - بنستخدم
#           ipapi.co اللي HTTPS مجاني + بدون rate limit صارم)
# ============================================================

_geo_cache: dict[str, dict] = {}
_cache_lock = threading.Lock()

# Queue للـ IPs اللي محتاجة lookup
_lookup_queue: list[str] = []
_queue_lock = threading.Lock()


PRIVATE_PREFIXES = (
    "127.", "10.", "::1", "localhost",
    "192.168.", "169.254.",
    "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
    "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
)


def is_private(ip: str) -> bool:
    """FIX #10 من #2: استخدام ipaddress module بدل prefix list يدوي"""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return any(ip.startswith(p) for p in PRIVATE_PREFIXES)


def _fetch_location_https(ip: str) -> dict:
    """
    FIX #10: HTTPS فقط — ipapi.co مجاني و HTTPS بدون setting إضافي.
    Fallback: ip-api.com (HTTP فقط) اتشال تمامًا.
    """
    if is_private(ip):
        return {"country": "Local", "country_code": "LO",
                "lat": 30.0, "lon": 31.2, "city": "Local Network"}
    try:
        # ipapi.co — HTTPS مجاني، 1000 request/day
        url = f"https://ipapi.co/{ip}/json/"
        req = urllib.request.Request(
            url, headers={"User-Agent": "MostafaFirewall/1.0"}
        )
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.loads(resp.read().decode())
        if data.get("error"):
            raise ValueError(data.get("reason", "API error"))
        return {
            "country":      data.get("country_name", "Unknown"),
            "country_code": data.get("country_code", "??"),
            "city":         data.get("city", ""),
            "lat":          float(data.get("latitude", 0)),
            "lon":          float(data.get("longitude", 0)),
        }
    except Exception as e:
        print(f"[geoip.py] ⚠️ lookup failed for {ip}: {e}")
        return {"country": "Unknown", "country_code": "??",
                "lat": 0.0, "lon": 0.0, "city": ""}


def get_location(ip: str) -> dict:
    """
    FIX #9: بترجع الـ location فورًا من الـ cache.
    لو مش موجودة، بتضيف الـ IP للـ queue والـ worker بيعمل الـ lookup في الخلفية.
    """
    with _cache_lock:
        if ip in _geo_cache:
            return _geo_cache[ip]

    # مش موجودة في الـ cache — ضيفها للـ queue
    with _queue_lock:
        if ip not in _lookup_queue and not is_private(ip):
            _lookup_queue.append(ip)

    # ارجع placeholder مؤقت من غير blocking
    return {"country": "Resolving...", "country_code": "??",
            "lat": 0.0, "lon": 0.0, "city": ""}


def _geoip_worker_loop():
    """
    FIX #9: background thread بيعمل GeoIP lookups واحد وراء الثاني،
    من غير ما يأثر على الـ Dashboard response time خالص.
    """
    while True:
        ip = None
        with _queue_lock:
            if _lookup_queue:
                ip = _lookup_queue.pop(0)

        if ip:
            # تأكد مش موجود في الـ cache قبل ما ننادي الـ API
            with _cache_lock:
                if ip in _geo_cache:
                    continue
            result = _fetch_location_https(ip)
            with _cache_lock:
                _geo_cache[ip] = result
            time.sleep(1.1)  # rate limit: أقل من 1 request/second لـ ipapi.co
        else:
            time.sleep(2)    # مفيش شغل — استنى شوية


def start_geoip_worker():
    """بتشغّل الـ GeoIP background worker — لازم تتنادى مرة عند بدء التشغيل"""
    t = threading.Thread(target=_geoip_worker_loop, daemon=True)
    t.start()
    print("✅ [geoip.py] GeoIP background worker started (HTTPS only)")
    return t


def get_top_attack_locations(csv_file: str, limit: int = 20) -> list[dict]:
    """
    بترجع أعلى attacking IPs مع مواقعهم من الـ cache (فورًا - مش blocking).
    FIX #9: مش بتستدعي الـ API مباشرة في الـ request - بس بتقرا الـ cache.
    """
    from logger import get_top_blocked_ips
    top_ips = get_top_blocked_ips(limit=limit)

    results = []
    for ip, count in top_ips:
        if is_private(ip):
            continue
        loc = get_location(ip)   # بترجع من الـ cache فورًا أو placeholder
        if loc.get("lat") == 0 and loc.get("lon") == 0:
            continue              # مش متحددة الـ location لسه — هتظهر في refresh جاي
        results.append({
            "ip":      ip,
            "count":   count,
            "country": loc["country"],
            "code":    loc["country_code"],
            "city":    loc["city"],
            "lat":     loc["lat"],
            "lon":     loc["lon"],
        })
    return results
