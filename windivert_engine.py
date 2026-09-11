"""
windivert_engine.py — Inline Packet Prevention Engine
======================================================

الفرق الجوهري عن Scapy:
========================
  Scapy (firewall.py):
    الباكت يوصل للجهاز → يتفحص → يتبلوك التالي (Detect-then-Block)
    يعني الباكت الأول من أي هجوم بيوصل دايمًا.

  WinDivert (هذا الملف):
    الباكت يتوقف في الـ kernel قبل ما يوصل → يتفحص → يعدي أو يتمسح
    يعني مفيش باكت هجوم يوصل للتطبيق خالص. (True Inline IPS)

Architecture:
=============
  Network Card
      ↓
  WinDivert Driver (kernel level)
      ↓
  windivert_engine.py يمسك الباكت
      ↓
  نفس detection logic بتاع firewall.py (process_packet)
      ↓
  ALLOW → يعيد الباكت للشبكة (WinDivert.send)
  BLOCK → يمسح الباكت (مش بيبعته خالص)
           + يضيف Windows Firewall rule (netsh) عشان التالي يتبلوك أسرع

ملاحظات مهمة:
==============
  1. محتاج pydivert مثبتة: pip install pydivert
  2. لازم يشتغل كـ Administrator (زي Scapy بالظبط)
  3. لو WinDivert مش متاح — المشروع بيرجع لـ Scapy تلقائياً (Fallback)
  4. مش بيعطّل أي feature موجودة — كل الـ detection logic اللي في
     firewall.py بيشتغل نفسه هنا بالظبط.

الاستخدام:
==========
  from windivert_engine import start_windivert, WINDIVERT_AVAILABLE
  if WINDIVERT_AVAILABLE:
      start_windivert()   # True Inline IPS
  else:
      start_firewall()    # Fallback to Scapy
"""

import threading
import struct
import ipaddress
from datetime import datetime

# ============================================================
# تحقق من وجود pydivert قبل أي حاجة
# ============================================================
try:
    import pydivert
    WINDIVERT_AVAILABLE = True
except ImportError:
    WINDIVERT_AVAILABLE = False
    print("[windivert] ⚠️ pydivert مش متثبتة — شغّل: pip install pydivert")
except Exception as _e:
    WINDIVERT_AVAILABLE = False
    print(f"[windivert] ⚠️ WinDivert driver error: {_e}")


# ============================================================
# Import الـ detection logic من firewall.py
# (نفس الكود بالظبط — مش بنكرر أي حاجة)
# ============================================================
try:
    from firewall import (
        detect_injection,
        classify_severity,
        get_packet_direction,
        _is_private_ip,
        _get_stream_payload,
        ANOMALY_ENABLED,
        PREVENTION_ENABLED,
        THREAT_INTEL_ENABLED,
    )
    _FIREWALL_IMPORTED = True
except ImportError as _e:
    _FIREWALL_IMPORTED = False
    print(f"[windivert] ⚠️ couldn't import firewall.py: {_e}")

from blocker import (
    block_ip_safe,
    blocked_ips_cache,
    _save_block_to_db,
    SYSTEM,
)
from logger import log_data
from rules import get_dynamic_blacklist, is_port_blocked


# ============================================================
# الـ Filter — نمسك TCP و UDP بس (مش ICMP وغيره)
# "outbound" = الباكتات الطالعة من الجهاز (عشان نفحص الـ OUTBOUND كمان)
# ============================================================
WINDIVERT_FILTER = "ip and (tcp or udp)"


# ============================================================
# Packet Parser — بنقرا الـ IP + TCP/UDP headers يدوياً
# لأن pydivert بيعطينا raw bytes مش Scapy packet
# ============================================================
def _parse_packet(raw: bytes) -> dict | None:
    """
    بتقرا الـ IP header وTCP/UDP header من الـ raw bytes.
    بترجع dict فيه src_ip, dst_ip, protocol, src_port, dst_port, payload
    أو None لو الباكت مش IP صالح.
    """
    if len(raw) < 20:
        return None

    # IP header
    version_ihl = raw[0]
    ihl = (version_ihl & 0x0F) * 4   # header length بالبايت
    protocol = raw[9]                  # 6=TCP, 17=UDP

    src_ip = ".".join(str(b) for b in raw[12:16])
    dst_ip = ".".join(str(b) for b in raw[16:20])

    if len(raw) < ihl:
        return None

    src_port = dst_port = 0
    payload  = b""

    if protocol == 6 and len(raw) >= ihl + 20:
        # TCP header
        src_port = struct.unpack("!H", raw[ihl:ihl+2])[0]
        dst_port = struct.unpack("!H", raw[ihl+2:ihl+4])[0]
        tcp_data_offset = ((raw[ihl+12] >> 4) & 0xF) * 4
        tcp_flags_byte  = raw[ihl+13]
        payload = raw[ihl + tcp_data_offset:]

        # TCP flags كـ string (زي Scapy)
        flags = ""
        if tcp_flags_byte & 0x02: flags += "S"   # SYN
        if tcp_flags_byte & 0x10: flags += "A"   # ACK
        if tcp_flags_byte & 0x01: flags += "F"   # FIN
        if tcp_flags_byte & 0x04: flags += "R"   # RST
        if tcp_flags_byte & 0x08: flags += "P"   # PSH

        return {
            "src_ip": src_ip, "dst_ip": dst_ip,
            "protocol": "TCP",
            "src_port": src_port, "dst_port": dst_port,
            "flags": flags,
            "payload": payload,
        }

    elif protocol == 17 and len(raw) >= ihl + 8:
        # UDP header
        src_port = struct.unpack("!H", raw[ihl:ihl+2])[0]
        dst_port = struct.unpack("!H", raw[ihl+2:ihl+4])[0]
        payload  = raw[ihl+8:]

        return {
            "src_ip": src_ip, "dst_ip": dst_ip,
            "protocol": "UDP",
            "src_port": src_port, "dst_port": dst_port,
            "flags": "",
            "payload": payload,
        }

    return None


# ============================================================
# Decision Engine — نفس منطق firewall.py بالضبط
# ============================================================
def _should_block(pkt_info: dict) -> tuple[bool, str, str]:
    """
    بتاخد معلومات الباكت وبترجع (block: bool, reason: str, severity: str).
    نفس الترتيب بالظبط زي process_packet في firewall.py:
      0. Threat Intelligence
      1. Blacklist
      2. Port blocking (INBOUND فقط)
      3. Injection detection (INBOUND فقط)
      4. Anomaly detection (INBOUND فقط)
    """
    src_ip   = pkt_info["src_ip"]
    dst_ip   = pkt_info["dst_ip"]
    dst_port = pkt_info["dst_port"]
    src_port = pkt_info["src_port"]
    flags    = pkt_info.get("flags", "")
    payload  = pkt_info.get("payload", b"")

    # Early return — IP محظور بالفعل في الـ cache
    if src_ip in blocked_ips_cache:
        return True, "Cached Block", "HIGH"

    direction = get_packet_direction(src_ip, dst_ip)

    # لو LOCAL traffic — مش بنبلوكه
    if direction == "LOCAL":
        return False, "", "INFO"

    target_ip = src_ip if direction != "OUTBOUND" else dst_ip

    # 0. Prevention (SYN Flood + Geo-block)
    if PREVENTION_ENABLED and _FIREWALL_IMPORTED:
        try:
            from prevention import run_prevention_checks, get_escalated_duration
            is_threat, prev_reason, prev_severity = run_prevention_checks(
                src_ip, dst_port, flags
            )
            if is_threat:
                duration = get_escalated_duration(src_ip)
                _save_block_to_db(
                    src_ip, reason=prev_reason,
                    severity=prev_severity,
                    source="windivert_prevention",
                    duration_seconds=duration
                )
                return True, prev_reason, prev_severity
        except Exception:
            pass

    # 0.5. Threat Intelligence
    if THREAT_INTEL_ENABLED and direction == "INBOUND" and _FIREWALL_IMPORTED:
        try:
            from threat_intel import threat_intel
            ti_block, ti_score = threat_intel.should_block(src_ip)
            if ti_block:
                return True, f"Threat Intelligence (AbuseIPDB: {ti_score}%)", "CRITICAL"
        except Exception:
            pass

    # 1. Blacklist
    try:
        from cache import get_cached_blacklist
        blacklist = get_cached_blacklist()
    except Exception:
        blacklist = get_dynamic_blacklist()

    if src_ip in blacklist or dst_ip in blacklist:
        return True, "BLACKLISTED_IP", "HIGH"

    # 2. Port blocking — INBOUND فقط
    if direction == "INBOUND":
        port_blocked, port_sev, _ = is_port_blocked(dst_port)
        if port_blocked:
            return True, "BLOCKED_PORT", port_sev

    # 3. Injection detection — INBOUND فقط
    if direction == "INBOUND" and payload and _FIREWALL_IMPORTED:
        payload_start = payload[:8].upper()
        is_http = any(payload_start.startswith(m) for m in [
            b"GET ", b"POST ", b"PUT ", b"DELETE", b"PATCH ", b"HEAD ", b"OPTION"
        ])
        if is_http or dst_port in (80, 8080, 8500, 8000):
            stream_key = (src_ip, src_port, dst_ip, dst_port)
            combined   = _get_stream_payload(stream_key, payload)
            payload_str = combined.decode("utf-8", errors="ignore")
            found, category = detect_injection(payload_str)
            if found:
                return True, category, classify_severity(category, "BLOCKED")

    # 4. Anomaly detection
    if ANOMALY_ENABLED and direction == "INBOUND" and _FIREWALL_IMPORTED:
        try:
            from anomaly import anomaly_detector
            anom = anomaly_detector.check(src_ip, dst_port, payload)
            if anom:
                return True, f"Anomaly: {anom.reason}", anom.severity
        except Exception:
            pass

    return False, "", "INFO"


# ============================================================
# Main WinDivert Loop
# ============================================================
def _windivert_loop():
    """
    الحلقة الرئيسية:
    1. بتمسك كل باكت IP/TCP/UDP
    2. بتحلله
    3. لو ALLOW → بتبعته (WinDivert.send)
    4. لو BLOCK → بتمسحه (مش بتبعته) + تسجل + تحظر
    """
    print("🛡️ [WinDivert] Inline Prevention Engine ACTIVE")
    print(f"   Filter: {WINDIVERT_FILTER}")
    print("   كل باكت بيتوقف ويتفحص قبل ما يوصل للتطبيق ✅")

    try:
        with pydivert.WinDivert(WINDIVERT_FILTER) as w:
            for packet in w:
                try:
                    raw = bytes(packet.raw)
                    pkt_info = _parse_packet(raw)

                    if pkt_info is None:
                        # مش قادر نقرأه — نعدّيه بأمان
                        w.send(packet)
                        continue

                    block, reason, severity = _should_block(pkt_info)

                    if block:
                        # ❌ BLOCK — مش بنبعت الباكت خالص
                        src_ip   = pkt_info["src_ip"]
                        dst_ip   = pkt_info["dst_ip"]
                        dst_port = pkt_info["dst_port"]
                        ts       = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                        print(f"🚫 [WinDivert] DROPPED | {src_ip} → {dst_ip}:{dst_port} | {reason}")

                        # تسجيل + حظر دائم بـ netsh عشان التالي أسرع
                        log_data(ts, "BLOCKED", src_ip, dst_ip, dst_port, reason, severity)
                        block_ip_safe(src_ip, reason=reason, severity=severity)

                        # مش بنعمل w.send(packet) — الباكت اتمسح

                    else:
                        # ✅ ALLOW — بنبعت الباكت يكمل طريقه
                        w.send(packet)

                except Exception as _pkt_err:
                    # لو في error في معالجة باكت واحد — نعدّيه بأمان ونكمل
                    try:
                        w.send(packet)
                    except Exception:
                        pass

    except PermissionError:
        print("❌ [WinDivert] محتاج صلاحيات Administrator")
        print("   شغّل VS Code أو CMD كـ Administrator")
    except Exception as _e:
        print(f"❌ [WinDivert] Error: {_e}")
        print("   تأكد إن WinDivert driver متثبت مع pydivert")


def start_windivert(daemon: bool = True) -> threading.Thread | None:
    """
    بتشغّل الـ WinDivert engine في background thread.

    Parameters:
        daemon: True = بيوقف لما البرنامج يوقف (افتراضي)

    Returns:
        Thread object أو None لو WinDivert مش متاح

    Usage في main.py:
        from windivert_engine import start_windivert, WINDIVERT_AVAILABLE
        if WINDIVERT_AVAILABLE:
            t = start_windivert()
            print("✅ Inline IPS active")
        else:
            start_firewall_fast()  # Fallback
    """
    if not WINDIVERT_AVAILABLE:
        print("[windivert] ⚠️ WinDivert مش متاح — استخدم start_firewall_fast()")
        return None

    if not _FIREWALL_IMPORTED:
        print("[windivert] ⚠️ firewall.py import فشل — WinDivert مش هيشتغل صح")
        return None

    t = threading.Thread(target=_windivert_loop, name="WinDivert-IPS")
    t.daemon = daemon   # daemon=True = بيوقف لما البرنامج يوقف
    t.start()
    return t
