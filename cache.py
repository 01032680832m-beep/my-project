import sqlite3
import threading
import time
from rules import BLACKLIST_IPS

# ============================================================
# cache.py — ملف جديد، مش بيعدل في أي كود أصلي
# الهدف: قراءة الـ DB مرة كل 10 ثواني بدل كل باكت
# ============================================================

_blacklist_cache = set(BLACKLIST_IPS)
_cache_lock = threading.Lock()

def _refresh_cache():
    global _blacklist_cache
    while True:
        try:
            conn = sqlite3.connect('firewall.db')
            cursor = conn.cursor()
            cursor.execute('SELECT ip_address FROM blacklist')
            db_ips = {row[0] for row in cursor.fetchall()}
            conn.close()
            with _cache_lock:
                _blacklist_cache = set(BLACKLIST_IPS) | db_ips
        except Exception as e:
            print(f"[cache.py] ⚠️ فشل تحديث الـ cache: {e}")
        time.sleep(10)

def get_cached_blacklist():
    """استخدمها في firewall.py بدل get_dynamic_blacklist"""
    with _cache_lock:
        return set(_blacklist_cache)

def add_to_cache(ip):
    """لما تبلوك IP من الداشبورد يتضاف فوراً للـ cache"""
    with _cache_lock:
        _blacklist_cache.add(ip)

# === تعديل (نقطة 27): لازم دالة مقابلة لـ add_to_cache عشان unblock_ip
# تقدر تشيل الـ IP من الـ cache فورًا، بدل ما تستنى لحد الـ refresh
# التلقائي (لحد 10 ثواني) واللي أثناءها الفايروال هيفضل يحظره غلط ===
def remove_from_cache(ip):
    """لما تعمل unblock لـ IP، يتشال فورًا من الـ cache"""
    with _cache_lock:
        _blacklist_cache.discard(ip)

_refresh_thread = threading.Thread(target=_refresh_cache, daemon=True)
_refresh_thread.start()
print("✅ [cache.py] Blacklist cache started — refreshing every 10 seconds")
