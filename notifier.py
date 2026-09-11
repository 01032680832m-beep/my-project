import smtplib
import threading
import time
import json
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from collections import deque

# ============================================================
# notifier.py — ملف جديد خالص
# الوظيفة: إرسال إنذار email لما يحصل هجوم + حفظ الإنذارات
# ============================================================

# ← غيّر البيانات دي لبياناتك (أو ظبطها من الداشبورد عبر /api/set_email)
EMAIL_SENDER   = "your_email@gmail.com"
EMAIL_PASSWORD = "your_app_password"      # App Password من Google
EMAIL_RECEIVER = "your_email@gmail.com"
EMAIL_ENABLED  = False   # ← خليها True لما تحط بياناتك الحقيقية

EMAIL_CONFIG_FILE = "email_config.json"

# === تعديل: لو ظبطت environment variables، بتاخد أولوية على الملف ومبتتخزنش
# على القرص خالص (أأمن). لو مش موجودة، بيرجع للـ JSON العادي (وده أضعف أمنيًا
# لأنه plain text على القرص - يفضل استخدام environment variables في أي بيئة حقيقية).
_USE_ENV = bool(os.environ.get("MOSTAFA_EMAIL_SENDER") and os.environ.get("MOSTAFA_EMAIL_PASSWORD"))
if _USE_ENV:
    EMAIL_SENDER   = os.environ.get("MOSTAFA_EMAIL_SENDER", EMAIL_SENDER)
    EMAIL_PASSWORD = os.environ.get("MOSTAFA_EMAIL_PASSWORD", EMAIL_PASSWORD)
    EMAIL_RECEIVER = os.environ.get("MOSTAFA_EMAIL_RECEIVER", EMAIL_RECEIVER)
    EMAIL_ENABLED  = True
    print("✅ [notifier.py] إعدادات الإيميل اتقرت من environment variables (مش من ملف)")

def load_email_config():
    """بتحمّل إعدادات الإيميل المحفوظة (لو موجودة) وقت startup"""
    global EMAIL_SENDER, EMAIL_PASSWORD, EMAIL_RECEIVER, EMAIL_ENABLED
    if _USE_ENV:
        return  # الأولوية للـ environment variables - متلمسش الملف خالص
    if os.path.exists(EMAIL_CONFIG_FILE):
        try:
            with open(EMAIL_CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            EMAIL_SENDER   = cfg.get("sender", EMAIL_SENDER)
            EMAIL_RECEIVER = cfg.get("receiver", EMAIL_RECEIVER)
            EMAIL_ENABLED  = cfg.get("enabled", EMAIL_ENABLED)

            stored_password = cfg.get("password", EMAIL_PASSWORD)
            # === تعديل (نقطة 22): لو الباسورد متشفّرة، نفكّها بالمفتاح المحلي ===
            if cfg.get("_encrypted"):
                fernet = _get_fernet()
                if fernet:
                    try:
                        EMAIL_PASSWORD = fernet.decrypt(stored_password.encode()).decode()
                    except Exception:
                        print("[notifier.py] ⚠️ فشل فك تشفير الباسورد - المفتاح "
                              "(.email_key) مفقود أو اتغيّر. هتحتاج تعيد إدخال "
                              "بيانات الإيميل من الداشبورد.")
                else:
                    print("[notifier.py] ⚠️ الباسورد متشفّرة لكن مكتبة "
                          "cryptography مش متثبتة - مقدرش أفكها. "
                          "(pip install cryptography)")
            else:
                EMAIL_PASSWORD = stored_password

            print("✅ [notifier.py] تم تحميل إعدادات الإيميل المحفوظة")
        except Exception as e:
            print(f"[notifier.py] ⚠️ فشل تحميل إعدادات الإيميل: {e}")


def _get_fernet():
    """
    === تعديل (نقطة 22): تشفير الباسورد at-rest ===
    بترجع Fernet cipher مبني على مفتاح محلي (.email_key) — بيتولّد أول
    مرة بس ويتحفظ في ملف منفصل (مضاف لـ .gitignore عشان محدش يرفعه
    بالغلط). لو مكتبة cryptography مش متثبتة، بترجع None والكود بيرجع
    تلقائيًا لتخزين plain text (زي الأول) مع تحذير واضح - مفيش crash.
    """
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        return None

    key_file = ".email_key"
    try:
        if os.path.exists(key_file):
            with open(key_file, "rb") as f:
                key = f.read()
        else:
            key = Fernet.generate_key()
            with open(key_file, "wb") as f:
                f.write(key)
        return Fernet(key)
    except Exception as e:
        print(f"[notifier.py] ⚠️ فشل التعامل مع مفتاح التشفير: {e}")
        return None


def save_email_config():
    """بتحفظ إعدادات الإيميل الحالية على القرص (لو مش شغالين بـ environment variables)"""
    # FIX #23: رفض الحفظ لو cryptography مش موجودة
    try:
        _encrypt("test")
    except RuntimeError as e:
        print(str(e))
        return False

    if _USE_ENV:
        print("[notifier.py] ⚠️ الإعدادات جايه من environment variables - مش هتتحفظ في ملف")
        return
    try:
        fernet = _get_fernet()
        if fernet:
            password_to_store = fernet.encrypt(EMAIL_PASSWORD.encode()).decode()
            encrypted_flag = True
        else:
            # === fallback: لو cryptography مش متثبتة، نحفظ plain text زي
            # الأول بدل ما نمنع الحفظ خالص - بس بنحذّر بوضوح ===
            password_to_store = EMAIL_PASSWORD
            encrypted_flag = False
            print("[notifier.py] ⚠️ الباسورد هتتحفظ plain text (مكتبة "
                  "cryptography مش متثبتة). لتشفيرها: pip install cryptography")

        with open(EMAIL_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump({
                "sender": EMAIL_SENDER,
                "password": password_to_store,
                "receiver": EMAIL_RECEIVER,
                "enabled": EMAIL_ENABLED,
                "_encrypted": encrypted_flag,
            }, f)
    except Exception as e:
        print(f"[notifier.py] ⚠️ فشل حفظ إعدادات الإيميل: {e}")

# تحميل الإعدادات المحفوظة فور استيراد الملف
load_email_config()

# قايمة آخر 50 إنذار (بتتعرض في الداشبورد)
recent_alerts = deque(maxlen=50)

# منع تكرار الإنذار لنفس الـ IP في أقل من 60 ثانية
_alert_cooldown = {}
COOLDOWN_SECONDS = 60

def send_alert(ip, reason="DDoS Attack", blocked_count=0):
    """
    بتبعت إنذار لما يحصل هجوم.
    بتتستدعى من main.py أو firewall.py
    """
    now = time.time()

    # تحقق من الـ cooldown
    if ip in _alert_cooldown:
        if now - _alert_cooldown[ip] < COOLDOWN_SECONDS:
            return
    _alert_cooldown[ip] = now

    # حفظ الإنذار في الـ deque عشان يتعرض في الداشبورد
    alert = {
        "time": time.strftime("%H:%M:%S"),
        "ip": ip,
        "reason": reason,
        "blocked": blocked_count
    }
    recent_alerts.appendleft(alert)
    # FIX #24: حفظ الـ alert في SQLite عشان يفضل بعد الـ restart
    try:
        import sqlite3 as _sq2
        _c2 = _sq2.connect("firewall.db")
        _c2.execute(
            """CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT, ip TEXT, reason TEXT, blocked INTEGER,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        _c2.execute(
            "INSERT INTO security_alerts (time, ip, reason, blocked) VALUES (?,?,?,?)",
            (alert["time"], alert["ip"], alert["reason"], alert["blocked"])
        )
        _c2.commit()
        _c2.close()
    except Exception:
        pass
    print(f"🚨 ALERT: {ip} — {reason} | Blocked: {blocked_count}")

    # إرسال email في thread منفصل عشان مايوقفش السيرفر
    if EMAIL_ENABLED:
        t = threading.Thread(target=_send_email, args=(ip, reason, blocked_count), daemon=True)
        t.start()

def _send_email(ip, reason, blocked_count):
    """بترسل الـ email فعلياً"""
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"🚨 Mostafa Firewall Alert — Attack Detected from {ip}"
        msg["From"]    = EMAIL_SENDER
        msg["To"]      = EMAIL_RECEIVER

        html = f"""
        <html><body style="font-family:Arial;background:#0d1117;color:#c9d1d9;padding:20px;">
          <div style="max-width:500px;margin:auto;background:#161b22;border:1px solid #f85149;border-radius:12px;padding:24px;">
            <h2 style="color:#ff7b72;">🚨 Attack Detected</h2>
            <table style="width:100%;border-collapse:collapse;">
              <tr><td style="color:#8b949e;padding:8px 0;">Source IP</td>
                  <td style="color:#58a6ff;font-weight:bold;">{ip}</td></tr>
              <tr><td style="color:#8b949e;padding:8px 0;">Reason</td>
                  <td style="color:#ff7b72;">{reason}</td></tr>
              <tr><td style="color:#8b949e;padding:8px 0;">Total Blocked</td>
                  <td style="color:#3fb950;">{blocked_count}</td></tr>
              <tr><td style="color:#8b949e;padding:8px 0;">Time</td>
                  <td>{time.strftime("%Y-%m-%d %H:%M:%S")}</td></tr>
            </table>
            <p style="margin-top:20px;color:#8b949e;font-size:12px;">Mostafa Firewall — Real-Time IPS</p>
          </div>
        </body></html>
        """
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(EMAIL_SENDER, EMAIL_PASSWORD)
            server.sendmail(EMAIL_SENDER, EMAIL_RECEIVER, msg.as_string())
        print(f"✅ Alert email sent for {ip}")
    except Exception as e:
        print(f"⚠️ Email failed: {e}")

def get_recent_alerts():
    """بترجع آخر الإنذارات عشان تتعرض في الداشبورد"""
    return list(recent_alerts)
