import os
import platform

blocked_ips_cache = set()
SYSTEM = platform.system()   # "Windows" | "Linux" | "Darwin" 


# ============================================================
# Cross-Platform Firewall Commands
# Windows  → netsh advfirewall
# Linux    → iptables
# macOS    → pfctl
# ============================================================
def _get_block_commands(ip: str, direction: str = "in") -> list:
    """بترجع الأمر الصح لحظر IP حسب نظام التشغيل"""
    if SYSTEM == "Windows":
        rule_name = f"Block {ip} {'In' if direction == 'in' else 'Out'}"
        return [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            f"dir={direction}",
            f"remoteip={ip}",
            "action=block"
        ]
    elif SYSTEM == "Linux":
        chain = "INPUT" if direction == "in" else "OUTPUT"
        src_or_dst = "-s" if direction == "in" else "-d"
        return ["sudo", "iptables", "-A", chain, src_or_dst, ip, "-j", "DROP"]
    elif SYSTEM == "Darwin":  # macOS
        return ["sudo", "pfctl", "-t", "blocklist", "-T", "add", ip]
    else:
        raise OSError(f"[blocker.py] OS غير مدعوم: {SYSTEM}")


def _get_unblock_commands(ip: str, direction: str = "in") -> list:
    """بترجع الأمر الصح لإلغاء حظر IP حسب نظام التشغيل"""
    if SYSTEM == "Windows":
        rule_name = f"Block {ip} {'In' if direction == 'in' else 'Out'}"
        return [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={rule_name}"
        ]
    elif SYSTEM == "Linux":
        chain = "INPUT" if direction == "in" else "OUTPUT"
        src_or_dst = "-s" if direction == "in" else "-d"
        return ["sudo", "iptables", "-D", chain, src_or_dst, ip, "-j", "DROP"]
    elif SYSTEM == "Darwin":
        return ["sudo", "pfctl", "-t", "blocklist", "-T", "delete", ip]
    else:
        raise OSError(f"[blocker.py] OS غير مدعوم: {SYSTEM}")


def _rule_exists_linux(ip: str, direction: str = "in") -> bool:
    """تحقق من وجود iptables rule (Linux only)"""
    chain = "INPUT" if direction == "in" else "OUTPUT"
    src_or_dst = "-s" if direction == "in" else "-d"
    try:
        result = import_subprocess().run(
            ["sudo", "iptables", "-C", chain, src_or_dst, ip, "-j", "DROP"],
            capture_output=True
        )
        return result.returncode == 0
    except Exception:
        return False

def import_subprocess():
    import subprocess
    return subprocess

# === تعديل: block_ip() القديمة كانت بتستخدم os.system() (بدون validation
# وبدون error handling - لو الأمر فشل، الكود يكمل عادي وكأنه نجح). كانت لسه
# موجودة كـ "security debt" حتى لو مش مستخدمة، لأن أي كود جديد ممكن يستوردها
# بالغلط بدل block_ip_safe. دلوقتي بقت مجرد alias آمن - أي حد يستخدمها
# (قديم أو جديد) هياخد فعليًا سلوك block_ip_safe تلقائيًا ===
def block_ip(ip):
    """Alias قديم — بيوجّه لـ block_ip_safe() الآمنة دايمًا"""
    return block_ip_safe(ip)

# ============================================================
# block_ip_safe — بتستخدم subprocess بدل os.system
# ============================================================
import subprocess
import ipaddress

def block_ip_safe(ip, reason="", severity="MEDIUM"):
    """نسخة آمنة من block_ip — FIX #5 #6: بتحدد مدة الحظر وبتحفظه في DB"""
    _block_reason = reason  # للاستخدام في الحظر + DB
    try:
        ipaddress.ip_address(ip)   # تحقق إن الـ IP صالح فعلاً
    except ValueError:
        print(f"[blocker.py] ⚠️ IP غير صالح، تم تجاهله: {ip}")
        return

    if ip in blocked_ips_cache:
        return

    # === تعديل: كل rule بتتحقق لوحدها. زمان لو الـ In نجح والـ Out فشل،
    # الـ exception كانت بتوقف الكود قبل ما يضيف الـ IP للـ cache خالص،
    # فالمحاولة كانت بتتكرر تاني في كل باكت جديد وتضيف "Block In" rules مكررة.
    in_ok, out_ok = False, False
    # تحقق من وجود rule قبل الإضافة (Windows) أو Linux check
    def _rule_exists_win(name):
        """Windows: تحقق إن netsh rule موجودة"""
        try:
            result = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name={name}"],
                capture_output=True
            )
            return result.returncode == 0
        except Exception:
            return False

    # Block Inbound
    try:
        if SYSTEM == "Windows":
            rule_name_in = f"Block {ip} In"
            if _rule_exists_win(rule_name_in):
                in_ok = True   # موجودة بالفعل
            else:
                subprocess.run(_get_block_commands(ip, "in"), check=True, capture_output=True)
                in_ok = True
        elif SYSTEM == "Linux":
            if not _rule_exists_linux(ip, "in"):
                subprocess.run(_get_block_commands(ip, "in"), check=True, capture_output=True)
            in_ok = True
        else:
            subprocess.run(_get_block_commands(ip, "in"), check=True, capture_output=True)
            in_ok = True
    except Exception as e:
        print(f"[blocker.py] ⚠️ فشل حظر In لـ {ip}: {e}")

    # Block Outbound
    try:
        if SYSTEM == "Windows":
            rule_name_out = f"Block {ip} Out"
            if _rule_exists_win(rule_name_out):
                out_ok = True   # موجودة بالفعل
            else:
                subprocess.run(_get_block_commands(ip, "out"), check=True, capture_output=True)
                out_ok = True
        elif SYSTEM == "Linux":
            if not _rule_exists_linux(ip, "out"):
                subprocess.run(_get_block_commands(ip, "out"), check=True, capture_output=True)
            out_ok = True
        else:
            subprocess.run(_get_block_commands(ip, "out"), check=True, capture_output=True)
            out_ok = True
    except Exception as e:
        print(f"[blocker.py] ⚠️ فشل حظر Out لـ {ip}: {e}")

    if in_ok or out_ok:
        blocked_ips_cache.add(ip)
        try:
            from cache import add_to_cache
            add_to_cache(ip)
        except Exception:
            pass
        # FIX #6: حفظ الحظر في DB عشان يفضل موجود بعد الـ restart
        duration = get_block_duration(_block_reason if "_block_reason" in dir() else "")
        _save_block_to_db(ip, reason=_block_reason if "_block_reason" in dir() else "",
                          severity="HIGH", source="auto", duration_seconds=duration)
        print(f"🔥 IP BLOCKED SAFELY: {ip} (in={in_ok}, out={out_ok}) [OS: {SYSTEM}]")
    else:
        print(f"[blocker.py] ⚠️ فشل حظر {ip} في الاتجاهين - هتتم إعادة المحاولة")


# ============================================================
# === تعديل (نقطة 27): Unblock IP ===
# كان فيه BLOCK بس مفيش UNBLOCK - يعني لو حد اتحظر بالغلط (false
# positive)، الحل الوحيد كان تدخل يدوي في Windows Firewall نفسه.
# الدالة دي بتمسح الـ netsh rules فعليًا وتشيل الـ IP من كل الأماكن
# اللي بيتفحص فيها (blocked_ips_cache + blacklist cache).
# ============================================================
def unblock_ip(ip):
    """بتمسح قواعد الحظر بتاعت IP معيّن من Windows Firewall + كل الكاشات"""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        print(f"[blocker.py] ⚠️ IP غير صالح، تم تجاهل الـ unblock: {ip}")
        return False

    in_ok, out_ok = False, False
    try:
        subprocess.run(_get_unblock_commands(ip, "in"), check=True, capture_output=True)
        in_ok = True
    except Exception as e:
        print(f"[blocker.py] ⚠️ فشل مسح rule In لـ {ip}: {e}")

    try:
        subprocess.run(_get_unblock_commands(ip, "out"), check=True, capture_output=True)
        out_ok = True
    except Exception as e:
        print(f"[blocker.py] ⚠️ فشل مسح rule Out لـ {ip}: {e}")

    # نشيله من الـ cache بتاعت blocker بغض النظر عن نجاح netsh - عشان
    # على الأقل الفايروال بتاعنا (Layer 1) يوقف اعتباره IP محظور
    blocked_ips_cache.discard(ip)
    try:
        from cache import remove_from_cache
        remove_from_cache(ip)
    except Exception:
        pass

    print(f"🔓 IP UNBLOCKED: {ip} (in_removed={in_ok}, out_removed={out_ok})")
    return in_ok or out_ok


# ============================================================
# FIX #5 — Block Duration Policy (Temporary Blocks)
# ============================================================
# بدل الحظر الدائم لكل حاجة، دلوقتي كل نوع هجوم عنده مدة حظر مناسبة:
#   SQL Injection / Command Injection  → 24 ساعة (هجوم متعمد)
#   XSS / Path Traversal              → 2 ساعة
#   Repeated Attack / Rate Limit      → 2 ساعة
#   BLOCKED_PORT                       → 30 دقيقة (ممكن false positive)
#   Manual Block (من الداشبورد)        → دائم (الأدمن عارف إيه بيعمله)
# ============================================================
BLOCK_DURATIONS = {
    "SQL Injection":      24 * 3600,   # 24 ساعة
    "Command Injection":  24 * 3600,
    "XSS":                 2 * 3600,   # ساعتين
    "Path Traversal":      2 * 3600,
    "DDoS Rate Limit":     2 * 3600,
    "BLACKLISTED_IP":     None,         # دائم
    "BLOCKED_PORT":       30 * 60,      # 30 دقيقة
    "Manual":             None,         # دائم (من الداشبورد)
}

def get_block_duration(reason: str) -> "int | None":
    """
    بترجع مدة الحظر بالثواني أو None للحظر الدائم.
    لو الـ reason من prevention engine → Auto-escalation يتحكم في المدة.
    """
    if "prevention" in reason.lower() or "syn flood" in reason.lower()             or "geo-block" in reason.lower():
        return None   # prevention.py هتحدد المدة عبر get_escalated_duration()
    for key, duration in BLOCK_DURATIONS.items():
        if key.lower() in reason.lower():
            return duration
    return 2 * 3600  # افتراضي: ساعتين


# ============================================================
# FIX #6 — حفظ الـ auto blocks في DB + تنظيف المنتهية
# ============================================================
def _save_block_to_db(ip: str, reason: str = "", severity: str = "MEDIUM",
                       source: str = "auto", duration_seconds=None):
    """بتحفظ IP محظور في active_blocks مع وقت انتهاء الحظر"""
    import sqlite3
    from datetime import datetime, timedelta
    try:
        expires_at = None
        if duration_seconds is not None:
            expires_at = (datetime.now() + timedelta(seconds=duration_seconds)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        conn = sqlite3.connect("firewall.db")
        conn.execute(
            """INSERT OR REPLACE INTO active_blocks
               (ip_address, reason, severity, source, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (ip, reason, severity, source, expires_at)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[blocker.py] ⚠️ فشل حفظ الحظر في DB: {e}")


def cleanup_expired_blocks():
    """
    بتمسح الـ blocks المنتهية وقتها من DB + cache.
    بتتنادى تلقائيًا من start_block_cleanup_scheduler().
    """
    import sqlite3
    from datetime import datetime
    try:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect("firewall.db")
        expired = conn.execute(
            "SELECT ip_address FROM active_blocks WHERE expires_at IS NOT NULL AND expires_at < ?",
            (now,)
        ).fetchall()
        if expired:
            ips = [r[0] for r in expired]
            conn.execute(
                "DELETE FROM active_blocks WHERE expires_at IS NOT NULL AND expires_at < ?",
                (now,)
            )
            conn.commit()
            # نشيلهم من الـ in-memory cache كمان
            for ip in ips:
                blocked_ips_cache.discard(ip)
                try:
                    from cache import remove_from_cache
                    remove_from_cache(ip)
                except Exception:
                    pass
            print(f"🔓 [blocker.py] {len(ips)} حظر مؤقت انتهى وقته واتشال: {ips}")
        conn.close()
    except Exception as e:
        print(f"[blocker.py] ⚠️ cleanup_expired_blocks failed: {e}")


def start_block_cleanup_scheduler(interval_minutes: int = 5):
    """بتشغّل cleanup_expired_blocks كل N دقيقة في الخلفية"""
    import threading, time

    def _loop():
        while True:
            time.sleep(interval_minutes * 60)
            cleanup_expired_blocks()

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    print(f"✅ [blocker.py] Block expiry scheduler started (every {interval_minutes} min)")
    return t


def load_active_blocks_to_cache():
    """
    عند بدء التشغيل: بتحمّل الـ blocks النشطة من DB لـ blocked_ips_cache.
    FIX #6: بكده لو السيرفر عمل restart، مش بيضيع تاريخ الحظر.
    """
    import sqlite3
    from datetime import datetime
    try:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn = sqlite3.connect("firewall.db")
        rows = conn.execute(
            """SELECT ip_address FROM active_blocks
               WHERE expires_at IS NULL OR expires_at > ?""",
            (now,)
        ).fetchall()
        conn.close()
        for row in rows:
            blocked_ips_cache.add(row[0])
        if rows:
            print(f"✅ [blocker.py] {len(rows)} IP محظور اتحمل من DB للـ cache")
    except Exception as e:
        print(f"[blocker.py] ⚠️ load_active_blocks_to_cache failed: {e}")
