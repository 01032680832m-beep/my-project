"""
prevention.py — Proactive Threat Prevention Engine
===================================================

ملاحظة معمارية مهمة:
    Port Scan Detection و Rate Limiting موجودين بالفعل في anomaly.py
    (AnomalyDetector._check_port_scan و _check_rate).
    
    الملف ده بيضيف الـ 3 طبقات الجديدة اللي مش موجودة:
    
    1. SYN Flood Detection   — كشف SYN packets على مستوى TCP flags
                               (مختلف عن rate detection لأنه بيشوف نوع الباكت)
    2. Geo-blocking          — حظر دول معينة من BLOCKED_COUNTRIES env var
    3. Auto-escalation       — IP يكرر الهجوم يتحظر أطول كل مرة

Architecture:
    firewall.py → run_prevention_checks() → [geo, syn, escalation]
    firewall.py → anomaly_detector.check() → [rate, port_scan, entropy]
    
    الاتنين بيشتغلوا مع بعض بدون تكرار.
"""

import os
import time
import sqlite3
import threading
from collections import defaultdict, deque


# ============================================================
# 1. SYN Flood Detection
# ============================================================
# الفرق عن الـ rate detection في anomaly.py:
#   rate detection: بيعد كل الباكتات (TCP + UDP + غيرها)
#   SYN detection:  بيعد بس الـ SYN packets (TCP handshake initiation)
#   SYN Flood = كمية ضخمة من اتصالات نصف مفتوحة بتأكل resources السيرفر
#   حتى لو إجمالي الـ traffic معقول، SYN flood ممكن يكون كارثي

SYN_THRESHOLD = 50     # عدد SYN packets في الـ window
SYN_WINDOW    = 5      # ثواني

_syn_tracker: dict[str, deque] = defaultdict(deque)
_syn_lock = threading.Lock()


def check_syn_flood(src_ip: str, tcp_flags: str) -> "tuple[bool, str | None]":
    """
    بيفحص SYN Flood — بس لو الباكت SYN (flags == 'S').
    
    SYN-ACK (SA) و ACK (A) = جزء من handshake عادي، مش بنعدّهم.
    
    Returns: (is_flooding: bool, reason: str | None)
    """
    # بنفحص بس SYN الخالصة، مش SYN-ACK
    if tcp_flags != "S":
        return False, None

    with _syn_lock:
        now     = time.time()
        tracker = _syn_tracker[src_ip]
        tracker.append(now)

        # نمسح الـ timestamps القديمة خارج الـ window
        cutoff = now - SYN_WINDOW
        while tracker and tracker[0] < cutoff:
            tracker.popleft()

        count = len(tracker)
        if count > SYN_THRESHOLD:
            rate = count / SYN_WINDOW
            return True, f"SYN Flood ({count} SYN/{SYN_WINDOW}s = {rate:.0f}/s)"

    return False, None


# ============================================================
# 2. Geo-blocking
# ============================================================
# بيحظر IPs من دول معينة بناءً على env var.
# 
# عشان تفعّل: ضيف في .env:
#   BLOCKED_COUNTRIES=CN,RU,KP
#
# بيستخدم الـ GeoIP cache اللي في geoip.py (مش بيعمل API call جديد)
# عشان نتجنب blocking على الـ performance.

_raw_countries = os.environ.get("BLOCKED_COUNTRIES", "").split(",")
BLOCKED_COUNTRIES: set[str] = {
    c.strip().upper() for c in _raw_countries if c.strip()
}

if BLOCKED_COUNTRIES:
    print(f"[prevention.py] 🌍 Geo-blocking active: {BLOCKED_COUNTRIES}")
else:
    print("[prevention.py] 🌍 Geo-blocking: disabled (set BLOCKED_COUNTRIES env var)")


def check_geo_block(src_ip: str) -> "tuple[bool, str | None]":
    """
    بيفحص لو الـ IP من دولة محظورة.
    بيستخدم الـ GeoIP cache الموجود في geoip.py (non-blocking).
    
    Returns: (is_blocked: bool, reason: str | None)
    """
    if not BLOCKED_COUNTRIES:
        return False, None

    # نستخدم الـ cache الموجود بدل API call جديد
    try:
        from geoip import get_location
        loc = get_location(src_ip)
        country = loc.get("country_code", "").upper()

        if country and country != "??" and country in BLOCKED_COUNTRIES:
            return True, f"Geo-blocked: {country} ({loc.get('country', country)})"

    except Exception:
        pass   # لو GeoIP مش شغال — مش بنبلوك (fail-open)

    return False, None


# ============================================================
# 3. Auto-escalation (Smart Block Duration)
# ============================================================
# كل ما IP اتحظر أكتر، المدة بتطول:
#   أول مرة   → 2 ساعات
#   تاني مرة  → 24 ساعة
#   تالت مرة+ → دائم

ESCALATION_TABLE = {
    0: 2  * 3600,   # أول مرة: 2 ساعات
    1: 24 * 3600,   # تاني مرة: 24 ساعة
    2: None,        # تالت مرة+: دائم
}


def get_escalated_duration(src_ip: str) -> "int | None":
    """
    بيحسب مدة الحظر بناءً على تاريخ الـ IP في security_events.
    
    Returns: مدة بالثواني أو None للحظر الدائم
    """
    try:
        conn  = sqlite3.connect("firewall.db")
        # === تعديل (Audit bug #2): كان بيستخدم COUNT(DISTINCT created_at)،
        # وده غلط لأن created_at دقته ثانية واحدة بس - أي burst سريع (كذا
        # هجمة في نفس الثانية) كان بيتحسب كـ "مرة واحدة بس"، فالمهاجم اللي
        # بيضرب بسرعة (الحالة الأخطر) كان فعليًا بيتحسب أضعف تصعيد.
        # COUNT(*) بيعد كل صف فعليًا بغض النظر عن تطابق التوقيت ===
        count = conn.execute(
            """SELECT COUNT(*)
               FROM security_events
               WHERE source_ip = ? AND action = 'BLOCKED'""",
            (src_ip,)
        ).fetchone()[0]
        conn.close()

        # نحدد مستوى الـ escalation
        level    = min(count, max(ESCALATION_TABLE.keys()))
        duration = ESCALATION_TABLE.get(level, ESCALATION_TABLE[0])

        if duration is None:
            print(f"[prevention.py] 🔴 {src_ip} → Permanent block (offense #{count + 1})")
        else:
            hours = duration // 3600
            print(f"[prevention.py] ⚡ {src_ip} → {hours}h block (offense #{count + 1})")

        return duration

    except Exception:
        return ESCALATION_TABLE[0]   # fallback: 2 ساعات


# ============================================================
# 4. Prevention Events Logger
# ============================================================
def log_prevention_event(src_ip: str, prevention_type: str,
                          reason: str, severity: str):
    """بتحفظ Prevention event في prevention_events table"""
    try:
        import time as _t
        conn = sqlite3.connect("firewall.db")
        conn.execute(
            """INSERT INTO prevention_events
               (timestamp, src_ip, prevention_type, reason, severity)
               VALUES (?, ?, ?, ?, ?)""",
            (_t.strftime("%Y-%m-%d %H:%M:%S"),
             src_ip, prevention_type, reason, severity)
        )
        conn.commit()
        conn.close()
    except Exception:
        pass   # logging failure لا يوقف الـ prevention


# ============================================================
# 5. Master Prevention Check
# ============================================================
def run_prevention_checks(
    src_ip:    str,
    dst_port,
    tcp_flags: str = ""
) -> "tuple[bool, str, str]":
    """
    بتشغّل كل فحوصات الـ Prevention بالترتيب وبترجع أول threat.
    
    الترتيب مهم:
      1. Geo-block أولاً  (أسرع — من الـ cache)
      2. SYN Flood        (TCP-specific)
    
    ملاحظة: Port Scan و Rate Limit موجودين في anomaly.py
            وبيتشغلوا منفصلاً في firewall.py عشان نتجنب التكرار.
    
    Returns: (is_threat: bool, reason: str, severity: str)
    """
    # 1. Geo-blocking
    blocked, reason = check_geo_block(src_ip)
    if blocked:
        log_prevention_event(src_ip, "GEO_BLOCK", reason, "HIGH")
        return True, reason, "HIGH"

    # 2. SYN Flood
    if tcp_flags:
        blocked, reason = check_syn_flood(src_ip, tcp_flags)
        if blocked:
            log_prevention_event(src_ip, "SYN_FLOOD", reason, "CRITICAL")
            return True, reason, "CRITICAL"

    return False, "", "INFO"
