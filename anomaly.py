"""
anomaly.py — Anomaly-Based Intrusion Detection
===============================================

الفرق بين Signature Detection (الموجود في firewall.py) وAnomaloy Detection:

  Signature: بتدور على patterns معروفة ("select from", "<script>", إلخ)
             → بتقفش attacks معروفة بس، سهل التحايل عليها بتشفير أو obfuscation

  Anomaly:   بتتعلم الـ "normal behavior" وبتكشف الشاذ عنه
             → بتقفش zero-day attacks وهجمات غير معروفة حتى لو مفيش signature ليها

الخوارزميات المنفّذة فعليًا في الملف ده (3 من 5):
  1. Rate-based Detection    — كشف IP بيبعت أكتر من X باكت في Y ثانية
  2. Port Scan Detection     — كشف IP بيجرب ports كتير في وقت قصير (Reconnaissance)
  3. Payload Entropy         — كشف payloads مشفرة أو obfuscated (entropy عالي = مريب)

=== تعديل (Audit bug #3أ): التوثيق القديم كان بيدّعي كمان "Connection
Velocity" و"Geographic Anomaly" كخوارزميات رابعة وخامسة، لكنهم معندهمش
أي implementation فعلي في الملف (مفيش _check_connection_velocity() ولا
_check_geo_anomaly()، والثوابت CONNECTION_SPIKE و_baseline_pps و
MIN_SAMPLES_FOR_BASELINE متعرّفين بس مش مستخدمين في أي مكان). التوثيق
اتصحح ليطابق الكود الفعلي بدل ما يدّعي قدرة مش موجودة. الثوابت اتسابت
في الكود كـ "محجوزة لتطوير مستقبلي" (شوف التعليق عندهم تحت) بدل ما
تتمسح خالص - ممكن حد يكمل عليها بعدين.

ملاحظة معمارية مهمة:
  الـ Anomaly Detector مش بيحظر لوحده — بيرجع AnomalyResult وعلى
  process_packet() تقرر هتحظر أو هتسجل فقط. ده intentional separation of concerns.
"""

import time
import math
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field

# ============================================================
# Thresholds — قابلة للتعديل وقت التشغيل
# ============================================================
RATE_LIMIT_PPS        = 100    # باكتات في الثانية — فوق ده suspicious
RATE_LIMIT_WINDOW_SEC = 10     # نافذة الحساب
PORT_SCAN_THRESHOLD   = 15     # عدد ports مختلفة في نافذة واحدة
PORT_SCAN_WINDOW_SEC  = 30
ENTROPY_THRESHOLD     = 6.5    # entropy بالـ bits (max=8 لـ random data)

# === تعديل (Audit bug #3أ): الثابتين دول محجوزين لتطوير مستقبلي -
# مش مستخدمين حاليًا في أي خوارزمية شغالة (Connection Velocity وGeo
# Anomaly لسه مش متنفذين، شوف الـ docstring فوق) ===
CONNECTION_SPIKE      = 50     # [محجوز] تضاعف فجائي في الاتصالات مقارنة بالمتوسط
MIN_SAMPLES_FOR_BASELINE = 60  # [محجوز] دقيقة واحدة قبل ما نبدأ Anomaly detection حقيقية


@dataclass
class AnomalyResult:
    """نتيجة فحص الـ Anomaly لباكت واحد"""
    is_anomaly:  bool        = False
    reason:      str         = ""
    severity:    str         = "INFO"      # LOW / MEDIUM / HIGH / CRITICAL
    confidence:  float       = 0.0         # 0.0 → 1.0
    details:     dict        = field(default_factory=dict)

    def __bool__(self):
        return self.is_anomaly


# ============================================================
# Per-IP State — بيحتفظ بسلوك كل IP
# ============================================================

class IPBehaviorTracker:
    """
    بتتبع سلوك IP واحد عبر الزمن.
    كل IP بيكون عنده instance منفصلة في _ip_trackers.
    """
    __slots__ = (
        "ip", "packet_timestamps", "unique_ports",
        "port_timestamps", "connection_count",
        "first_seen", "last_seen", "_lock"
    )

    def __init__(self, ip: str):
        self.ip                = ip
        self.packet_timestamps = deque()   # timestamps لآخر N باكت
        self.unique_ports      = deque()   # (port, timestamp) للـ port scan
        self.connection_count  = deque()   # timestamps للـ connections
        self.first_seen        = time.time()
        self.last_seen         = time.time()
        self._lock             = threading.Lock()


# ============================================================
# Anomaly Detector
# ============================================================

class AnomalyDetector:
    """
    كلاس رئيسي — بيتعمل instance واحدة منه (singleton) وبتشتغل
    طول عمر البرنامج. كل packet بيمر عليها بـ check().
    """

    def __init__(self):
        self._trackers: dict[str, IPBehaviorTracker] = {}
        self._lock = threading.Lock()

        # Baseline للشبكة (متوسط packets/sec عبر الزمن)
        self._baseline_pps     = deque(maxlen=1440)   # [محجوز - Audit bug #3أ] آخر 24 ساعة بـ دقيقة دقيقة - مش مستخدمة حاليًا
        self._total_packets    = 0
        self._start_time       = time.time()

        # بدأ cleanup thread عشان الـ RAM متكبرش
        self._cleanup_thread = threading.Thread(
            target=self._cleanup_loop, daemon=True
        )
        self._cleanup_thread.start()

    def _get_tracker(self, ip: str) -> IPBehaviorTracker:
        with self._lock:
            if ip not in self._trackers:
                self._trackers[ip] = IPBehaviorTracker(ip)
            return self._trackers[ip]

    def _cleanup_loop(self):
        """بتشيل الـ trackers القديمة كل 5 دقايق عشان RAM لا تتضخم"""
        while True:
            time.sleep(300)
            now = time.time()
            with self._lock:
                stale = [
                    ip for ip, t in self._trackers.items()
                    if now - t.last_seen > 600   # 10 دقايق من غير نشاط
                ]
                for ip in stale:
                    del self._trackers[ip]
            if stale:
                print(f"[anomaly] 🧹 Cleaned {len(stale)} stale IP trackers")

    def check(self, src_ip: str, dst_port, payload_bytes: bytes = b"") -> AnomalyResult:
        """
        الدالة الرئيسية — بتفحص باكت واحد وبترجع AnomalyResult.

        Usage في process_packet():
            result = anomaly_detector.check(src_ip, port, raw_bytes)
            if result:
                is_blocked = True
                reason = f"Anomaly: {result.reason}"
        """
        now     = time.time()
        tracker = self._get_tracker(src_ip)
        self._total_packets += 1

        with tracker._lock:
            tracker.last_seen = now

            # 1. Rate-based Detection
            rate_result = self._check_rate(tracker, now)
            if rate_result:
                return rate_result

            # 2. Port Scan Detection
            if dst_port and dst_port != "N/A":
                scan_result = self._check_port_scan(tracker, dst_port, now)
                if scan_result:
                    return scan_result

            # 3. Payload Entropy Detection
            if payload_bytes:
                entropy_result = self._check_entropy(payload_bytes)
                if entropy_result:
                    return entropy_result

        return AnomalyResult()   # كل شيء عادي

    def _check_rate(self, tracker: IPBehaviorTracker, now: float) -> "AnomalyResult | None":
        """
        كشف Rate-based flooding:
        لو IP بعت > RATE_LIMIT_PPS باكت في آخر RATE_LIMIT_WINDOW_SEC ثانية
        """
        tracker.packet_timestamps.append(now)

        # احسب كم باكت في النافذة الحالية
        cutoff = now - RATE_LIMIT_WINDOW_SEC
        while tracker.packet_timestamps and tracker.packet_timestamps[0] < cutoff:
            tracker.packet_timestamps.popleft()

        count = len(tracker.packet_timestamps)
        pps   = count / RATE_LIMIT_WINDOW_SEC

        if pps > RATE_LIMIT_PPS:
            confidence = min(1.0, (pps - RATE_LIMIT_PPS) / RATE_LIMIT_PPS)
            severity   = "CRITICAL" if pps > RATE_LIMIT_PPS * 5 else "HIGH"
            return AnomalyResult(
                is_anomaly = True,
                reason     = f"Rate Anomaly ({pps:.0f} pkt/s > {RATE_LIMIT_PPS} limit)",
                severity   = severity,
                confidence = confidence,
                details    = {"pps": round(pps, 2), "threshold": RATE_LIMIT_PPS}
            )
        return None

    def _check_port_scan(self, tracker: IPBehaviorTracker, port, now: float) -> "AnomalyResult | None":
        """
        كشف Port Scanning (Reconnaissance):
        لو IP جرب > PORT_SCAN_THRESHOLD بورت مختلف في PORT_SCAN_WINDOW_SEC
        """
        tracker.port_timestamps.append((port, now))

        cutoff = now - PORT_SCAN_WINDOW_SEC
        while tracker.port_timestamps and tracker.port_timestamps[0][1] < cutoff:
            tracker.port_timestamps.popleft()

        unique = len(set(p for p, _ in tracker.port_timestamps))
        if unique > PORT_SCAN_THRESHOLD:
            confidence = min(1.0, unique / (PORT_SCAN_THRESHOLD * 2))
            return AnomalyResult(
                is_anomaly = True,
                reason     = f"Port Scan ({unique} ports in {PORT_SCAN_WINDOW_SEC}s)",
                severity   = "HIGH",
                confidence = confidence,
                details    = {"unique_ports": unique, "threshold": PORT_SCAN_THRESHOLD}
            )
        return None

    def _check_entropy(self, payload: bytes) -> "AnomalyResult | None":
        """
        كشف Encrypted/Obfuscated Payloads:
        Entropy عالي جداً (قريب من 8 bits) = الـ payload مشفر أو obfuscated.
        Legitimate HTTP/HTML traffic عادةً entropy بين 3.5-5.5.
        Encrypted shellcode أو base64 encoded malware: entropy > 6.5
        """
        if len(payload) < 64:   # صغير جداً عشان نعتمد عليه
            return None

        # حساب Shannon entropy
        freq = defaultdict(int)
        for byte in payload:
            freq[byte] += 1

        entropy = 0.0
        total   = len(payload)
        for count in freq.values():
            p        = count / total
            entropy -= p * math.log2(p)

        if entropy > ENTROPY_THRESHOLD:
            # === تعديل (Audit bug #3ب): كان بيفحص أول 3 بايتات بس
            # (\x16\x03\x01) - مهاجم يقدر يحط نفس الـ 3 بايتات دول في أول
            # أي payload مشفّر عشان "يتنكر" كـ TLS handshake ويتفادى الكشف
            # تمامًا. دلوقتي الفحص بيتأكد من 4 حاجات مع بعض (content type +
            # version + طول الـ record منطقي + نوع رسالة handshake معروف) -
            # مش TLS parser كامل، بس أصعب بكتير في التحايل من 3 بايتات ثابتة ===
            if self._looks_like_tls_handshake(payload):
                return None   # TLS handshake حقيقي على الأغلب — legitimate

            confidence = min(1.0, (entropy - ENTROPY_THRESHOLD) / (8.0 - ENTROPY_THRESHOLD))
            return AnomalyResult(
                is_anomaly = True,
                reason     = f"High Entropy Payload ({entropy:.2f} bits > {ENTROPY_THRESHOLD})",
                severity   = "MEDIUM",
                confidence = confidence,
                details    = {"entropy": round(entropy, 3), "payload_size": len(payload)}
            )
        return None

    @staticmethod
    def _looks_like_tls_handshake(payload: bytes) -> bool:
        """
        فحص أعمق (مش TLS parser كامل) لتقليل سهولة التحايل على استثناء
        الـ entropy القديم اللي كان بيفحص أول 3 بايتات بس:
          1. Content Type لازم يكون 0x16 (Handshake)
          2. Version لازم يكون SSL3.0/TLS1.0-1.3 (0x03, 0x00-0x04)
          3. طول الـ record (بايتات 4-5) لازم يكون رقم منطقي (مش صفر
             ومش أكبر من أقصى حجم TLS record معروف)
          4. أول بايت جوه الـ handshake (بايت 6) لازم يكون نوع رسالة
             TLS handshake معروف (ClientHello, ServerHello, Certificate, إلخ)
        """
        if len(payload) < 6:
            return False
        content_type = payload[0]
        if content_type != 0x16:
            return False
        major, minor = payload[1], payload[2]
        if major != 0x03 or minor not in (0x00, 0x01, 0x02, 0x03, 0x04):
            return False
        record_length = int.from_bytes(payload[3:5], "big")
        if record_length == 0 or record_length > 16384 + 2048:
            return False
        handshake_type = payload[5]
        valid_handshake_types = {0, 1, 2, 4, 5, 6, 8, 11, 12, 13, 14, 15, 16, 20, 24}
        return handshake_type in valid_handshake_types

    def get_stats(self) -> dict:
        """بترجع إحصائيات الـ Anomaly Detector — للداشبورد"""
        with self._lock:
            total_ips = len(self._trackers)

        uptime_sec = time.time() - self._start_time
        avg_pps    = self._total_packets / max(uptime_sec, 1)

        return {
            "tracked_ips":   total_ips,
            "total_packets": self._total_packets,
            "avg_pps":       round(avg_pps, 2),
            "uptime_sec":    round(uptime_sec),
            "thresholds": {
                "rate_pps":        RATE_LIMIT_PPS,
                "port_scan_ports": PORT_SCAN_THRESHOLD,
                "entropy_bits":    ENTROPY_THRESHOLD,
            }
        }


# ============================================================
# Singleton instance — بتتستورد في firewall.py
# ============================================================
anomaly_detector = AnomalyDetector()
print("✅ [anomaly.py] Anomaly Detection Engine initialized")
print(f"   Rate threshold: {RATE_LIMIT_PPS} pkt/s | "
      f"Port scan: {PORT_SCAN_THRESHOLD} ports | "
      f"Entropy: {ENTROPY_THRESHOLD} bits")
