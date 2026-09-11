# ============================================================
# MOSTAFA FIREWALL — Architecture Overview
# ============================================================
# Layer 1: Network-Level Detection (هذا الملف)
#   - Scapy بيراقب كل الباكتات الخام على الشبكة
#   - بيكشف: Blacklisted IPs, Blocked Ports, SQL Injection, XSS, Command Injection
#   - بيحظر عن طريق: Windows Firewall (netsh) via blocker.py
#
# Layer 2: Application-Level DoS Protection (main.py)
#   - Flask-Limiter بيحمي الـ Web Application من الـ flood
#   - بيرد بـ 429 Too Many Requests
#   - مش network IPS — ده web application protection
# ============================================================

from scapy.all import IP, TCP, UDP, IPv6
from datetime import datetime
from rules import get_dynamic_blacklist, is_port_blocked
from logger import log_data
from blocker import block_ip_safe, blocked_ips_cache
import re
import urllib.parse
import ipaddress

# Prevention Engine + Anomaly Detection + Threat Intelligence
try:
    from prevention import run_prevention_checks, get_escalated_duration
    PREVENTION_ENABLED = True
except ImportError:
    PREVENTION_ENABLED = False
    print("[firewall.py] ⚠️ prevention.py not found")

try:
    from anomaly import anomaly_detector
    ANOMALY_ENABLED = True
except ImportError:
    ANOMALY_ENABLED = False
    print("[firewall.py] anomaly.py not found")

try:
    from threat_intel import threat_intel
    THREAT_INTEL_ENABLED = True
except ImportError:
    THREAT_INTEL_ENABLED = False
    print("[firewall.py] threat_intel.py not found")
import html as _html_module
import unicodedata
# ============================================================
# Private IP Detection — IPv4 + IPv6
# ============================================================
def _is_private_ip(ip_str: str) -> bool:
    """
    تحقق إن الـ IP private باستخدام ipaddress module (أدق من prefix check يدوي).
    بيدعم IPv4 و IPv6 تلقائياً.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_private or ip_obj.is_loopback
    except ValueError:
        # لو مش IP صالح (مثلاً hostname) — نعتبره local عشان نتجنب block
        return True


# ============================================================
# Direction Detection — FIX #1 #2 #22 #26
# ============================================================
# المشكلة الجوهرية: كان الكود بيفحص كل باكت بغض النظر عن اتجاهه.
# النتيجة: Response من Google بيحتوي كلمة "select" في HTML معناه
# "SQL Injection من Google" — ده false positive واضح.
#
# الحل: نحدد اتجاه كل باكت أول حاجة:
#   INBOUND  = من الإنترنت لجهازك (dest_ip هو IP الجهاز)
#   OUTBOUND = من جهازك للإنترنت (src_ip هو IP الجهاز)
#
# وبناءً على الاتجاه:
#   Injection detection → على INBOUND HTTP requests فقط
#                        (الـ requests الجايه للسيرفر بتاعك)
#   Blacklist check     → على INBOUND src_ip فقط
#   Port blocking       → على INBOUND destination port فقط
# ============================================================
import socket as _socket

# IP addresses الجهاز الحالي (بيتحدث عند أول استخدام)
_LOCAL_IPS: set[str] = set()
_LOCAL_IPS_LOADED = False

def _get_local_ips() -> set[str]:
    """بتجمع كل IPs الجهاز الحالي (Wi-Fi + Ethernet + Loopback)"""
    global _LOCAL_IPS, _LOCAL_IPS_LOADED
    if _LOCAL_IPS_LOADED:
        return _LOCAL_IPS
    try:
        import socket
        hostname = socket.gethostname()
        # الطريقة دي بتجيب كل IPs مش بس الـ primary
        _LOCAL_IPS = set()
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0]
            if ":" not in ip:  # IPv4 فقط
                _LOCAL_IPS.add(ip)
        _LOCAL_IPS.add("127.0.0.1")
        _LOCAL_IPS.add("::1")   # IPv6 loopback
        _LOCAL_IPS_LOADED = True
        print(f"[firewall.py] Local IPs detected: {_LOCAL_IPS}")
    except Exception:
        _LOCAL_IPS = {"127.0.0.1", "192.168.1.1"}
    return _LOCAL_IPS


def get_packet_direction(src_ip: str, dst_ip: str) -> str:
    """
    بترجع اتجاه الباكت:
      "INBOUND"  — من الإنترنت لجهازك (src خارجي + dst محلي)
      "OUTBOUND" — من جهازك للإنترنت (src محلي + dst خارجي)
      "LOCAL"    — traffic داخلي بين processes على نفس الجهاز
      "UNKNOWN"  — مش قادر يحدد

    FIX: بيستخدم ipaddress.is_private() بدل prefix check يدوي
         بيدعم IPv4 و IPv6 تلقائياً ومن غير قايمة hardcoded
    """
    local_ips = _get_local_ips()

    # _is_private_ip يشمل: loopback + private ranges (IPv4 + IPv6)
    src_is_local = src_ip in local_ips or _is_private_ip(src_ip)
    dst_is_local = dst_ip in local_ips or _is_private_ip(dst_ip)

    if src_is_local and dst_is_local:
        return "LOCAL"
    if not src_is_local and dst_is_local:
        return "INBOUND"
    if src_is_local and not dst_is_local:
        return "OUTBOUND"
    return "UNKNOWN"



# ============================================================
# === تعديل #20: Event Classification ===
# بدل ما يبقى BLOCKED/ALLOWED بس، دلوقتي كل event عنده:
# Severity: LOW / MEDIUM / HIGH / CRITICAL
# Reason:   CLEAN_TRAFFIC / BLACKLISTED_IP / BLOCKED_PORT /
#           SQL_INJECTION / XSS / COMMAND_INJECTION / PATH_TRAVERSAL / RATE_LIMIT
# ============================================================
def classify_severity(reason: str, status: str) -> str:
    """بترجع مستوى خطورة الحدث بناءً على السبب"""
    if status == "ALLOWED":
        return "INFO"
    severity_map = {
        "SQL Injection":      "CRITICAL",
        "XSS":                "HIGH",
        "Command Injection":  "CRITICAL",
        "Path Traversal":     "HIGH",
        "BLACKLISTED_IP":     "HIGH",
        "BLOCKED_PORT":       "MEDIUM",
        "DDoS Rate Limit":    "HIGH",
        "Protocol Rule":      "LOW",
        "Clean Traffic":      "INFO",
    }
    for key, sev in severity_map.items():
        if key.lower() in reason.lower():
            return sev
    return "MEDIUM"


# === تعديل: كان بيستخدم string matching بسيط (["select","union",...] in payload)
# وده سهل التحايل عليه بـ (SeLeCt, %53elect, URL encoding, مسافات زيادة).
# دلوقتي: نعمل decode للـ URL encoding الأول، وبعدين نستخدم regex مرن (case-insensitive)
# بيقفش تنويعات معقولة، ومقسّم حسب نوع الهجوم عشان الـ reason يبقى أدق.
_INJECTION_PATTERNS = {
    "SQL Injection": [
        r"(\bunion\b\s*(\ball\b)?\s*select\b)",
        r"(\bselect\b.{0,40}\bfrom\b)",
        r"(\bdrop\b\s+\btable\b)",
        r"(\binsert\b\s+\binto\b)",
        r"(\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)",   # or 1=1
        r"(--\s|#\s|/\*)",                                 # SQL comments
    ],
    "XSS": [
        r"(<\s*script\b)",
        r"(on\w+\s*=\s*['\"])",     # onerror=, onload=...
        r"(javascript\s*:)",
        r"(<\s*img[^>]+onerror)",
    ],
    "Command Injection": [
        r"(;\s*(rm|cat|wget|curl|nc|bash|sh)\s)",
        r"(\|\s*(rm|cat|wget|curl|nc)\s)",
    ],
    "Path Traversal": [
        r"(\.\./){2,}",
        r"(\.\.\\){2,}",
    ],
}
_COMPILED_PATTERNS = {
    category: [re.compile(p, re.IGNORECASE) for p in patterns]
    for category, patterns in _INJECTION_PATTERNS.items()
}

def detect_injection(raw_payload: str):
    """
    بتاخد الـ payload الخام، تعمل عليه decode + normalize كامل، وترجع
    (True, "SQL Injection") لو لقت هجوم، أو (False, None) لو الترافيك عادي.

    === تعديل (نقطة 14): Pipeline أقوى من مجرد unquote() مرة واحدة:
    1. URL decode متكرر (لحد ما مفيش تغيير - يقفش double/triple encoding زي %2527)
    2. HTML entity decode (يقفش &lt;script&gt; بدل <script>)
    3. Unicode normalization (NFKC) - يقفش بعض حيل الـ full-width/lookalike chars
    4. Whitespace + lowercase normalize (زي الأول)
    """
    decoded = raw_payload

    # 1. URL decode متكرر - لحد 3 مرات أو لحد ما يبطل يتغير (double encoding)
    for _ in range(3):
        try:
            new_decoded = urllib.parse.unquote(decoded)
        except Exception:
            break
        if new_decoded == decoded:
            break
        decoded = new_decoded

    # 2. HTML entity decode (&lt; → <, &#x3C; → < .. الخ)
    try:
        decoded = _html_module.unescape(decoded)
    except Exception:
        pass

    # 3. Unicode normalization - يوحّد أشكال الحروف المتشابهة بصريًا
    try:
        decoded = unicodedata.normalize("NFKC", decoded)
    except Exception:
        pass

    # 4. توحيد المسافات + lowercase
    normalized = " ".join(decoded.lower().split())

    for category, patterns in _COMPILED_PATTERNS.items():
        for pattern in patterns:
            if pattern.search(normalized):
                return True, category
    return False, None


# ============================================================
# === تعديل (نقطة 9): توحيد المنطق ===
# كان عندنا firewall_engine (slow) و firewall_engine_fast منسوختين بنفس
# المنطق تقريبًا حرفيًا، بس بفروق دقيقة (blacklist source، blocker function).
# المشكلة إن أي تعديل detection لازم يتعمل مرتين، وده بالظبط اللي حصل قبل
# كده (زي نقطة 7 و8 - كانوا مصلحين في واحد وناقصين في التاني). دلوقتي المنطق
# كله في process_packet() واحدة، والاتنين بقوا مجرد wrappers رفيعة بيمرروا
# فرق الـ blacklist source والـ blocker بس.
# ============================================================
import time as _time

# ============================================================
# === تعديل (نقطة 12): TCP Stream Reassembly ===
# المشكلة: كل packet كان بيتفحص لوحده. لو هجوم SQL Injection اتقسم على
# أكتر من packet (زي "UN" في packet وبعدها "ION SELECT..." في التاني -
# وده بيحصل عادي جدًا لأي HTTP request كبير شوية)، كل packet لوحده
# مكانش هيطلع فيه أي كلمة مشبوهة، فالـ detection كان بيفوّته تمامًا.
#
# الحل: نجمع الـ payload بتاع نفس الاتصال (نفس src_ip+sport+dst_ip+dport)
# على مدى نافذة زمنية قصيرة، ونفحص المحتوى المجمّع كله مع بعض.
# ده مش TCP reassembly كامل بمواصفات RFC (مفيش sequence number ordering أو
# retransmission handling) - لكنه كافي جدًا لمعظم حالات الهجوم العملية،
# وأبسط بكتير من مكتبة reassembly كاملة لمشروع تخرج.
# ============================================================
_STREAM_BUFFERS = {}          # {(src_ip, sport, dst_ip, dport): (bytes_buffer, last_seen)}
_STREAM_MAX_SIZE = 8192        # أقصى حجم للـ buffer الواحد (8KB) - يكفي أي HTTP request عادي
_STREAM_TIMEOUT = 5.0          # لو الاتصال ساكت أكتر من 5 ثواني، نبدأ buffer جديد


def _get_stream_payload(key, new_chunk: bytes) -> bytes:
    """بتضيف chunk جديدة لبافر الاتصال وترجع المحتوى المجمّع كله"""
    now = _time.time()
    buf, last_seen = _STREAM_BUFFERS.get(key, (b"", now))

    # لو الاتصال ساكت من زمان، امسح القديم وابدأ من جديد (منع الذاكرة من التضخم)
    if now - last_seen > _STREAM_TIMEOUT:
        buf = b""

    buf += new_chunk
    if len(buf) > _STREAM_MAX_SIZE:
        buf = buf[-_STREAM_MAX_SIZE:]   # نحتفظ بآخر جزء بس

    _STREAM_BUFFERS[key] = (buf, now)

    # تنظيف خفيف لأي buffers قديمة تانية عشان الذاكرة متكبرش على المدى الطويل
    if len(_STREAM_BUFFERS) > 2000:
        stale = [k for k, (_, t) in _STREAM_BUFFERS.items() if now - t > _STREAM_TIMEOUT]
        for k in stale:
            _STREAM_BUFFERS.pop(k, None)

    return buf


def process_packet(packet, get_blacklist_fn, block_fn):
    """
    المنطق الموحّد لمعالجة أي باكت — مستخدم من firewall_engine و
    firewall_engine_fast مع بعض. أي تعديل detection هنا بيطبّق على الاتنين
    تلقائيًا، مفيش احتمال ننسى نعدل نسخة وننسى التانية تاني.

    Parameters:
        packet          : الباكت الخام من scapy
        get_blacklist_fn: دالة بترجع الـ blacklist الحالية (DB أو cache)
        block_fn        : دالة الحظر (block_ip_safe في الحالتين دلوقتي)
    """
    # التعامل مع IPv4 و IPv6
    if packet.haslayer(IP):
        src_ip   = packet[IP].src
        dst_ip   = packet[IP].dst
        protocol = "IPv4"
    elif packet.haslayer(IPv6):
        src_ip   = packet[IPv6].src
        dst_ip   = packet[IPv6].dst
        protocol = "IPv6"
    else:
        return  # مش IPv4 ولا IPv6

    # early-return لو الـ IP محظور بالفعل — نوفر processing ومنعملش log flood
    if src_ip in blocked_ips_cache:
        return

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    current_blacklist = get_blacklist_fn()

    port = "N/A"
    if packet.haslayer(TCP): port = packet[TCP].dport
    elif packet.haslayer(UDP): port = packet[UDP].dport

    # نحسب الـ direction هنا عشان الـ Prevention check يستخدمه
    direction = get_packet_direction(src_ip, dst_ip)

    # ============================================================
    # PREVENTION CHECKS — بيشتغلوا قبل أي حاجة تانية
    # SYN Flood + Geo-blocking (Port Scan + Rate = anomaly.py)
    # ============================================================
    if PREVENTION_ENABLED and direction != "LOCAL":
        try:
            tcp_flags = ""
            if packet.haslayer(TCP):
                tcp_flags = packet[TCP].sprintf("%TCP.flags%")

            is_threat, prev_reason, prev_severity = run_prevention_checks(
                src_ip, port if port != "N/A" else 0, tcp_flags
            )
            if is_threat:
                # نستخدم Auto-escalation للمدة
                duration = get_escalated_duration(src_ip)
                block_fn(src_ip)
                try:
                    from blocker import _save_block_to_db
                    _save_block_to_db(
                        src_ip, reason=prev_reason,
                        severity=prev_severity,
                        source="prevention",
                        duration_seconds=duration
                    )
                except Exception:
                    pass
                log_data(timestamp, "BLOCKED", src_ip, dst_ip,
                         port, prev_reason, prev_severity)
                return   # مش محتاج نكمل الفحوصات التانية
        except Exception as _pe:
            pass   # لو prevention فشل — نكمل عادي

    # FIX #1 #2 #22 #26 — Direction Detection
    # (direction اتحسب فوق عشان Prevention check يستخدمه)

    # الـ IP اللي ممكن يتبلوك هو دايمًا الـ remote IP:
    #   INBOUND  → المهاجم هو src_ip
    #   OUTBOUND → المهاجم هو dst_ip (نادر - reserved للمستقبل)
    #   LOCAL    → traffic داخلي، مش بنبلوكه إلا لو في الـ blacklist صراحة
    target_ip = src_ip if direction != "OUTBOUND" else dst_ip

    is_blocked = False
    reason = "Protocol Rule"

    # 0. Threat Intelligence (Proactive Defense)
    if THREAT_INTEL_ENABLED and direction == "INBOUND" and not is_blocked:
        ti_block, ti_score = threat_intel.should_block(src_ip)
        if ti_block:
            is_blocked = True
            reason     = f"Threat Intelligence (AbuseIPDB: {ti_score}%)"
            target_ip  = src_ip

    # 1. Blacklist check
    if not is_blocked and (src_ip in current_blacklist or dst_ip in current_blacklist):
        is_blocked = True
        reason = "BLACKLISTED_IP"
        # الـ IP اللي في الـ blacklist هو اللي يتبلوك
        target_ip = src_ip if src_ip in current_blacklist else dst_ip

    # 2. Port blocking — INBOUND فقط
    # FIX #2: مش بنبلوك الـ port لو الترافيك OUTBOUND (جهازك هو اللي طلب الاتصال)
    if not is_blocked and direction == "INBOUND":
        port_blocked, port_severity, _ = is_port_blocked(port)
        if port_blocked:
            is_blocked = True
            reason = "BLOCKED_PORT"

    # 3. Injection Detection — INBOUND HTTP requests فقط
    # FIX #1 #26: مش بنفحص الـ responses (OUTBOUND) عشان بتحتوي HTML/SQL عادي
    # من servers شرعيين زي Google وده كان السبب الأساسي للـ false positives
    if not is_blocked and direction == "INBOUND" and packet.haslayer('Raw'):
        raw_bytes = packet['Raw'].load
        if isinstance(raw_bytes, str):
            raw_bytes = raw_bytes.encode('utf-8', errors='ignore')

        # بنتأكد إن الـ payload ده HTTP request (مش response)
        # HTTP requests بتبدأ بـ: GET / POST / PUT / DELETE / PATCH / HEAD / OPTIONS
        payload_start = raw_bytes[:8].upper()
        is_http_request = any(
            payload_start.startswith(m)
            for m in [b"GET ", b"POST ", b"PUT ", b"DELETE", b"PATCH ", b"HEAD ", b"OPTION"]
        )

        # فحص الـ stream المجمّع للـ HTTP requests + أي TCP payload آخر مش HTTP response
        sport = packet[TCP].sport if packet.haslayer(TCP) else 0
        stream_key = (src_ip, sport, dst_ip, port)
        combined_payload = _get_stream_payload(stream_key, raw_bytes)

        # نفحص لو HTTP request صريح، أو port معروف (80/8080/8500)
        if is_http_request or port in (80, 8080, 8500, 8000):
            payload = combined_payload.decode('utf-8', errors='ignore')
            found, category = detect_injection(payload)
            if found:
                is_blocked = True
                reason = category

    # Anomaly Detection — بيكشف rate flooding + port scanning + high entropy
    if not is_blocked and ANOMALY_ENABLED and direction == "INBOUND":
        try:
            rb = packet["Raw"].load if packet.haslayer("Raw") else b""
            if isinstance(rb, str): rb = rb.encode("utf-8", errors="ignore")
            anom = anomaly_detector.check(src_ip, port, rb)
            if anom:
                is_blocked = True
                reason     = f"Anomaly: {anom.reason}"
                target_ip  = src_ip
        except Exception as _ae:
            pass

    if is_blocked:
        block_fn(target_ip)
        status = "BLOCKED"
    else:
        status = "ALLOWED"
        reason = f"Clean Traffic ({direction})"

    severity = classify_severity(reason, status)
    log_entry = f"[{timestamp}] [{severity}] {status} | {src_ip} -> {dst_ip} | Port: {port} | {reason}"
    print(log_entry)
    log_data(timestamp, status, src_ip, dst_ip, port, reason, severity)


def firewall_engine(packet):
    """النسخة العادية — بتقرا الـ blacklist من SQLite مباشرة كل باكت"""
    process_packet(packet, get_dynamic_blacklist, block_ip_safe)


try:
    from cache import get_cached_blacklist as _get_cached

    def firewall_engine_fast(packet):
        """النسخة السريعة — بتقرا الـ blacklist من الـ cache (ميموري) بدل DB"""
        process_packet(packet, _get_cached, block_ip_safe)
except Exception as _e:
    print(f"[firewall.py] cache not loaded: {_e}")
