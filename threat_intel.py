"""
threat_intel.py — Threat Intelligence Feed Integration
=======================================================

بدل ما ننتظر IP يهاجمنا ونكتشفه بالـ Signature أو Anomaly Detection،
الـ Threat Intelligence بتجيب قوائم بـ IPs معروفة إنها malicious من مصادر
موثوقة وبتحظرها قبل ما تعمل أي حاجة (Proactive Defense).

المصادر المستخدمة:
  1. AbuseIPDB   — قاعدة بيانات IPs المبلغ عنها من مجتمع الأمن
  2. Local Cache  — تخزين النتائج محلياً عشان نقلل الـ API calls

Architecture:
  Background Thread → يراجع كل IP جديد بيظهر في الـ traffic
                   → يسجل النتيجة في DB + يضيفه للـ cache لو malicious
  Firewall Engine  → يسأل should_block(ip) قبل أي packet processing
  Dashboard       → يعرض stats عن الـ threat intel في /api/threat_stats
"""

import sqlite3
import threading
import time
import json
import urllib.request
import urllib.error
import os
from collections import deque


# ============================================================
# Configuration
# ============================================================
ABUSEIPDB_API_KEY  = os.environ.get("ABUSEIPDB_API_KEY", "")
ABUSE_SCORE_THRESHOLD = 25     # أي IP عنده score > 25% = malicious
CACHE_TTL_HOURS    = 24        # نتيجة الـ lookup بتبقى صالحة 24 ساعة
MAX_LOOKUPS_PER_MIN = 10       # rate limit للـ free tier في AbuseIPDB


class ThreatIntelEngine:
    """
    محرك Threat Intelligence:
    - بيفحص كل IP جديد في الخلفية
    - بيحفظ النتائج في SQLite
    - بيرجع قرار block/allow في microseconds من الـ cache
    """

    def __init__(self):
        self._queue:    deque[str] = deque(maxlen=1000)
        self._queued:   set[str]  = set()      # للتأكد مش بنضيف نفس الـ IP مرتين
        self._lock      = threading.Lock()
        self._known_bad: set[str] = set()      # in-memory cache للـ malicious IPs
        self._known_good: set[str] = set()     # in-memory cache للـ clean IPs
        self._stats = {
            "lookups_total":    0,
            "malicious_found":  0,
            "api_calls":        0,
            "cache_hits":       0,
        }

        # تحميل الـ DB cache عند البدء
        self._load_cache_from_db()

        # تشغيل الـ background worker
        self._worker = threading.Thread(
            target=self._lookup_worker, daemon=True
        )
        self._worker.start()

        print("✅ [threat_intel.py] Threat Intelligence Engine initialized")
        if ABUSEIPDB_API_KEY:
            print(f"   AbuseIPDB: Connected (threshold: {ABUSE_SCORE_THRESHOLD}%)")
        else:
            print("   AbuseIPDB: No API key — set ABUSEIPDB_API_KEY env var for live feeds")
            print("   Running in local-cache mode only")

    def _get_db(self):
        """Thread-local SQLite connection"""
        conn = sqlite3.connect("firewall.db")
        conn.row_factory = sqlite3.Row
        # إنشاء الجدول لو مش موجود
        conn.execute("""
            CREATE TABLE IF NOT EXISTS threat_intel_cache (
                ip_address    TEXT PRIMARY KEY,
                is_malicious  INTEGER DEFAULT 0,
                abuse_score   INTEGER DEFAULT 0,
                country_code  TEXT    DEFAULT '',
                isp           TEXT    DEFAULT '',
                usage_type    TEXT    DEFAULT '',
                last_checked  DATETIME DEFAULT CURRENT_TIMESTAMP,
                source        TEXT    DEFAULT 'abuseipdb'
            )
        """)
        conn.commit()
        return conn

    def _load_cache_from_db(self):
        """عند البدء: تحميل الـ malicious IPs المعروفة للـ in-memory cache"""
        try:
            conn = self._get_db()
            # بس الـ IPs اللي اتفحصت في آخر 24 ساعة
            rows = conn.execute(
                """SELECT ip_address, is_malicious FROM threat_intel_cache
                   WHERE datetime(last_checked) > datetime('now', '-24 hours')"""
            ).fetchall()
            conn.close()
            for row in rows:
                if row["is_malicious"]:
                    self._known_bad.add(row["ip_address"])
                else:
                    self._known_good.add(row["ip_address"])
            if self._known_bad:
                print(f"   Loaded {len(self._known_bad)} known malicious IPs from cache")
        except Exception as e:
            print(f"[threat_intel] ⚠️ Cache load failed: {e}")

    def should_block(self, ip: str) -> tuple[bool, int]:
        """
        الدالة الرئيسية — بتتنادى لكل باكت.
        Returns: (block: bool, abuse_score: int)

        بترجع فوراً من الـ in-memory cache (O(1))
        لو مش موجودة بتضيف للـ queue للفحص في الخلفية.
        """
        self._stats["lookups_total"] += 1

        # Private IPs مش بنفحصهم
        if self._is_private(ip):
            return False, 0

        # فحص الـ in-memory cache أولاً
        if ip in self._known_bad:
            self._stats["cache_hits"] += 1
            return True, 100   # malicious

        if ip in self._known_good:
            self._stats["cache_hits"] += 1
            return False, 0    # clean

        # مش في الـ cache — ضيفه للـ queue
        with self._lock:
            if ip not in self._queued:
                # === تعديل (Audit bug #1): الـ deque(maxlen=1000) بتشيل أقدم
                # عنصر تلقائيًا لو امتلأ، لكن الـ set (_queued) مكنش بيتحدّث
                # وقت الحذف التلقائي ده - فالـ IP المشال كان يفضل في _queued
                # للأبد ويمنع نفسه من الدخول تاني (should_block هيرفضه دايمًا).
                # الحل: لو الـ queue هتوصل لأقصى سعتها، نشيل أقدم IP من الـ
                # set برضو قبل ما الـ deque تشيله من نفسها ===
                if len(self._queue) >= self._queue.maxlen:
                    evicted_ip = self._queue[0]   # ده اللي هيتشال تلقائيًا بعد append
                    self._queued.discard(evicted_ip)
                self._queued.add(ip)
                self._queue.append(ip)

        return False, 0   # مش blocking لحد ما يتفحص

    def _is_private(self, ip: str) -> bool:
        """فحص لو الـ IP private - IPv4 و IPv6"""
        try:
            import ipaddress
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False

    def _lookup_worker(self):
        """
        Background thread:
        - بياخد IP من الـ queue
        - بيفحصه على AbuseIPDB
        - بيحفظ النتيجة في DB + cache
        """
        last_api_call = 0
        calls_this_minute = 0
        minute_start = time.time()

        while True:
            ip = None
            with self._lock:
                if self._queue:
                    ip = self._queue.popleft()

            if not ip:
                time.sleep(1)
                continue

            # Rate limiting للـ API
            now = time.time()
            if now - minute_start > 60:
                calls_this_minute = 0
                minute_start = now

            if calls_this_minute >= MAX_LOOKUPS_PER_MIN:
                # انتظر لبداية الدقيقة الجديدة
                sleep_time = 60 - (now - minute_start)
                time.sleep(max(0, sleep_time))
                calls_this_minute = 0
                minute_start = time.time()

            # فحص الـ DB cache قبل الـ API
            db_result = self._check_db_cache(ip)
            if db_result is not None:
                # موجود في الـ DB وحديث
                if db_result:
                    self._known_bad.add(ip)
                else:
                    self._known_good.add(ip)
                with self._lock:
                    self._queued.discard(ip)
                continue

            # API call
            result = self._query_abuseipdb(ip)
            calls_this_minute += 1
            self._stats["api_calls"] += 1

            # حفظ في DB وcache
            self._save_to_db(ip, result)
            if result.get("is_malicious"):
                self._known_bad.add(ip)
                self._stats["malicious_found"] += 1
                print(f"🚨 [threat_intel] Malicious IP: {ip} "
                      f"(score: {result.get('abuse_score', 0)}% | "
                      f"country: {result.get('country_code', '??')} | "
                      f"ISP: {result.get('isp', 'Unknown')})")
            else:
                self._known_good.add(ip)

            with self._lock:
                self._queued.discard(ip)

            # delay بين الـ calls
            time.sleep(60 / MAX_LOOKUPS_PER_MIN)

    def _check_db_cache(self, ip: str) -> "bool | None":
        """
        بتتحقق من الـ DB cache.
        Returns: True (malicious) | False (clean) | None (مش موجود أو قديم)
        """
        try:
            conn = self._get_db()
            row = conn.execute(
                """SELECT is_malicious FROM threat_intel_cache
                   WHERE ip_address = ?
                   AND datetime(last_checked) > datetime('now', ? || ' hours')""",
                (ip, f"-{CACHE_TTL_HOURS}")
            ).fetchone()
            conn.close()
            if row:
                return bool(row["is_malicious"])
            return None
        except Exception:
            return None

    def _query_abuseipdb(self, ip: str) -> dict:
        """
        بتسأل AbuseIPDB API عن الـ IP.
        لو مفيش API key — بترجع clean افتراضياً.
        """
        if not ABUSEIPDB_API_KEY:
            return {"is_malicious": False, "abuse_score": 0, "source": "no_api_key"}

        try:
            url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
            req = urllib.request.Request(
                url,
                headers={
                    "Key":    ABUSEIPDB_API_KEY,
                    "Accept": "application/json",
                }
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode())["data"]

            score = data.get("abuseConfidenceScore", 0)
            return {
                "is_malicious": score >= ABUSE_SCORE_THRESHOLD,
                "abuse_score":  score,
                "country_code": data.get("countryCode", "??"),
                "isp":          data.get("isp", ""),
                "usage_type":   data.get("usageType", ""),
                "source":       "abuseipdb",
            }

        except urllib.error.HTTPError as e:
            if e.code == 429:
                print("[threat_intel] ⚠️ AbuseIPDB rate limit hit — backing off")
                time.sleep(60)
            return {"is_malicious": False, "abuse_score": 0, "source": "api_error"}
        except Exception as e:
            print(f"[threat_intel] ⚠️ API call failed for {ip}: {e}")
            return {"is_malicious": False, "abuse_score": 0, "source": "api_error"}

    def _save_to_db(self, ip: str, result: dict):
        """بتحفظ نتيجة الـ lookup في DB"""
        try:
            conn = self._get_db()
            conn.execute(
                """INSERT OR REPLACE INTO threat_intel_cache
                   (ip_address, is_malicious, abuse_score, country_code,
                    isp, usage_type, last_checked, source)
                   VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, ?)""",
                (
                    ip,
                    1 if result.get("is_malicious") else 0,
                    result.get("abuse_score", 0),
                    result.get("country_code", ""),
                    result.get("isp", ""),
                    result.get("usage_type", ""),
                    result.get("source", "unknown"),
                )
            )
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[threat_intel] ⚠️ DB save failed: {e}")

    def get_stats(self) -> dict:
        """إحصائيات للداشبورد"""
        return {
            **self._stats,
            "known_bad_cached":  len(self._known_bad),
            "known_good_cached": len(self._known_good),
            "queue_size":        len(self._queue),
            "api_key_set":       bool(ABUSEIPDB_API_KEY),
            "abuse_threshold":   ABUSE_SCORE_THRESHOLD,
        }

    def get_recent_threats(self, limit: int = 10) -> list[dict]:
        """آخر الـ IPs المكتشفة كـ malicious — للداشبورد"""
        try:
            conn = self._get_db()
            rows = conn.execute(
                """SELECT ip_address, abuse_score, country_code, isp, last_checked
                   FROM threat_intel_cache
                   WHERE is_malicious = 1
                   ORDER BY last_checked DESC
                   LIMIT ?""",
                (limit,)
            ).fetchall()
            conn.close()
            return [dict(r) for r in rows]
        except Exception:
            return []


# ============================================================
# Singleton
# ============================================================
threat_intel = ThreatIntelEngine()
