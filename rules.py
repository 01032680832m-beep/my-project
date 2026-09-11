import sqlite3

# القائمة الأساسية اللي إنت باعتها
BLACKLIST_IPS = ["104.208.16.90", "52.168.117.171"]

# ============================================================
# === تعديل (نقطة 15): Port Rule Engine ===
# كانت BLOCKED_PORTS مجرد list بسيط [21, 23, 445, ...] - أي اتصال للبورت
# ده كان BLOCKED جامد من غير مرونة، حتى لو كان traffic شرعي (زي SMB داخل
# شبكة داخلية). دلوقتي كل بورت عنده rule كاملة: severity، action, وممكن
# تعمله enable/disable من غير ما تمسحه من الكود.
# ============================================================
PORT_RULES = [
    {"port": 21,   "protocol": "TCP", "severity": "MEDIUM", "action": "BLOCK", "enabled": True,  "note": "FTP - غالبًا بدون تشفير"},
    {"port": 23,   "protocol": "TCP", "severity": "HIGH",   "action": "BLOCK", "enabled": True,  "note": "Telnet - بروتوكول قديم وغير آمن"},
    {"port": 445,  "protocol": "TCP", "severity": "MEDIUM", "action": "BLOCK", "enabled": True,  "note": "SMB - هدف شائع لهجمات الشبكة (زي WannaCry)"},
    {"port": 3389, "protocol": "TCP", "severity": "HIGH",   "action": "BLOCK", "enabled": True,  "note": "RDP - هدف شائع جدًا لهجمات brute-force"},
    {"port": 5900, "protocol": "TCP", "severity": "MEDIUM", "action": "BLOCK", "enabled": True,  "note": "VNC - وصول عن بعد غير مشفر غالبًا"},
]

# فهرس سريع بالبورت عشان الـ lookup في كل باكت يبقى O(1) بدل loop على القائمة
_PORT_RULES_INDEX = {r["port"]: r for r in PORT_RULES}

# === توافق خلفي: لو أي كود قديم لسه بيستخدم BLOCKED_PORTS كـ list مباشرة ===
BLOCKED_PORTS = [r["port"] for r in PORT_RULES if r["enabled"]]


def is_port_blocked(port):
    """
    بترجع (blocked: bool, severity: str, note: str) لبورت معيّن.
    بتحترم enabled=False - يعني تقدر توقف rule من غير ما تمسحه.
    """
    rule = _PORT_RULES_INDEX.get(port)
    if rule and rule["enabled"] and rule["action"] == "BLOCK":
        return True, rule["severity"], rule["note"]
    return False, None, None


def set_port_rule_enabled(port, enabled: bool):
    """تفعيل/تعطيل rule بورت معيّن وقت التشغيل - بيحدّث BLOCKED_PORTS كمان للتوافق"""
    global BLOCKED_PORTS
    rule = _PORT_RULES_INDEX.get(port)
    if rule:
        rule["enabled"] = enabled
        BLOCKED_PORTS = [r["port"] for r in PORT_RULES if r["enabled"]]
        return True
    return False


def get_dynamic_blacklist():
    """بتجيب الـ IPs من قاعدة البيانات وتدمجها مع القائمة الثابتة"""
    try:
        conn = sqlite3.connect('firewall.db')
        cursor = conn.cursor()
        cursor.execute('SELECT ip_address FROM blacklist')
        db_ips = [row[0] for row in cursor.fetchall()]
        conn.close()
        return list(set(BLACKLIST_IPS + db_ips))
    except sqlite3.Error as e:
        # === تعديل (نقطة 30): bare except: كانت بتلقط أي حاجة حتى
        # KeyboardInterrupt وSystemExit (يعني Ctrl+C كان ممكن "يتبلع" هنا
        # من غير ما توقف البرنامج فعليًا!). دلوقتي بتلقط sqlite3.Error
        # بس - وهو الاستثناء المتوقع فعليًا من العملية دي - وبتطبع تحذير
        # واضح بدل الصمت التام ===
        print(f"[rules.py] ⚠️ فشل قراءة الـ blacklist من DB: {e}")
        return BLACKLIST_IPS