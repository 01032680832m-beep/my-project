import sqlite3
import hashlib
import secrets
import time
from werkzeug.security import generate_password_hash, check_password_hash

# ============================================================
# auth.py — نظام المستخدمين والصلاحيات
#
# Roles:
#   admin   — صلاحيات كاملة (Block IPs, Clear Logs, إلخ)
#   analyst — بيشوف الداشبورد والـ Analytics بس (مش بيبلوك)
#   viewer  — بيشوف الداشبورد بس (read-only)
#
# FIX #15: بدل username == "mostafa" hardcoded،
#          بيتحقق من users table في SQLite
# FIX #16: بدل session["lockout_time"] اللي مرتبط بالـ browser،
#          محاولات تسجيل الدخول بتتسجل server-side في login_attempts
# ============================================================

# ============================================================
# === تعديل (نقطة 20): فصل حدود الـ Lockout بين IP و Account ===
#
# المشكلة في النسخة القديمة: MAX_ATTEMPTS=5 واحد بيتطبق على الاتنين
# (fail_by_user و fail_by_ip) بنفس القيمة. يعني أي حد بره (من أي IP)
# يقدر يبعت 5 محاولات فاشلة على username معروف زي "mostafa" ويقفل
# حساب الأدمن الحقيقي بالكامل - وده Account-Level DoS: المهاجم مش
# محتاج يعرف كلمة السر أصلًا، بس يعرف اسم المستخدم، والأدمن الحقيقي
# هيتقفل برضو من غير ما يقدر يعمل حاجة.
#
# الحل: سياستين منفصلتين:
#   - IP-based  (سريعة وصارمة): 5 محاولات / 30 ثانية / IP
#     → بتوقف أي brute-force من مصدر واحد بسرعة.
#   - Account-based (أوسع وأقل حدة): 20 محاولة / 5 دقايق / username
#     → لسه بتحمي الحساب من هجوم موزّع، لكن مش سهل إن حد يقفل حساب
#       حقيقي بـ 5 محاولات بس، والمدة أقصر (60 ثانية مش 30) عشان
#       ميبقاش عقاب طويل على المستخدم الحقيقي لو حصل معاه.
# ============================================================
IP_MAX_ATTEMPTS      = 5     # محاولات لكل IP
IP_WINDOW_SECONDS     = 30   # خلال آخر 30 ثانية
IP_LOCKOUT_SECONDS    = 30   # مدة قفل الـ IP

ACCOUNT_MAX_ATTEMPTS  = 20   # محاولات لكل username (أعلى بكتير من IP)
ACCOUNT_WINDOW_SECONDS = 300 # خلال آخر 5 دقايق
ACCOUNT_LOCKOUT_SECONDS = 60 # مدة قفل الحساب (أقصر من كان متوقع، مش عقاب دائم)

# === توافق خلفي - أي كود قديم لسه بيستورد الأسماء دي هيلاقيها شغالة ===
MAX_ATTEMPTS     = IP_MAX_ATTEMPTS
LOCKOUT_SECONDS  = IP_LOCKOUT_SECONDS
ATTEMPT_WINDOW   = ACCOUNT_WINDOW_SECONDS


def _get_conn():
    conn = sqlite3.connect("firewall.db")
    conn.row_factory = sqlite3.Row
    return conn


# ─────────────────────────────────────────
# User Management
# ─────────────────────────────────────────

def create_user(username: str, password: str, role: str = "viewer") -> bool:
    """
    بتنشئ user جديد في DB.
    Returns True لو نجح، False لو الـ username موجود بالفعل.
    """
    if role not in ("admin", "analyst", "viewer"):
        raise ValueError(f"Invalid role: {role}")
    try:
        conn = _get_conn()
        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username.strip().lower(), generate_password_hash(password), role)
        )
        conn.commit()
        conn.close()
        print(f"✅ [auth] User created: {username} ({role})")
        return True
    except sqlite3.IntegrityError:
        print(f"⚠️ [auth] Username already exists: {username}")
        return False


def get_user(username: str) -> dict | None:
    """
    بترجع بيانات الـ user من DB أو None لو مش موجود.
    """
    try:
        conn = _get_conn()
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username.strip().lower(),)
        ).fetchone()
        conn.close()
        return dict(row) if row else None
    except Exception as e:
        print(f"[auth] ⚠️ get_user failed: {e}")
        return None


def verify_password(username: str, password: str) -> bool:
    """بتتحقق إن الباسورد صح"""
    user = get_user(username)
    if not user:
        return False
    return check_password_hash(user["password_hash"], password)


def update_last_login(username: str):
    """بتحدث last_login في users table"""
    try:
        conn = _get_conn()
        conn.execute(
            "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE username = ?",
            (username.strip().lower(),)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[auth] ⚠️ update_last_login failed: {e}")


def get_user_role(username: str) -> str:
    """بترجع role الـ user أو 'viewer' افتراضياً"""
    user = get_user(username)
    return user["role"] if user else "viewer"


# ─────────────────────────────────────────
# FIX #16 — Server-Side Login Lockout
# ─────────────────────────────────────────

def record_login_attempt(username: str, ip: str, success: bool):
    """
    بتسجل محاولة تسجيل دخول في DB.
    server-side — مش مرتبطة بالـ session أو الـ browser.
    """
    try:
        conn = _get_conn()
        conn.execute(
            """INSERT INTO login_attempts (username, ip_address, success)
               VALUES (?, ?, ?)""",
            (username.strip().lower(), ip, 1 if success else 0)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[auth] ⚠️ record_attempt failed: {e}")


def _count_failures(conn, column: str, value: str, window_seconds: int) -> int:
    """helper: بتعد المحاولات الفاشلة لعمود معيّن (username أو ip_address) خلال نافذة زمنية"""
    since = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() - window_seconds))
    return conn.execute(
        f"""SELECT COUNT(*) FROM login_attempts
            WHERE {column} = ? AND success = 0 AND attempted_at > ?""",
        (value, since)
    ).fetchone()[0]


def _seconds_since_last_failure(conn, column: str, value: str) -> float:
    """helper: بترجع كام ثانية عدّت من آخر محاولة فاشلة لعمود معيّن"""
    row = conn.execute(
        f"""SELECT attempted_at FROM login_attempts
            WHERE {column} = ? AND success = 0
            ORDER BY attempted_at DESC LIMIT 1""",
        (value,)
    ).fetchone()
    if not row:
        return float("inf")
    import datetime
    last_time = datetime.datetime.strptime(row[0], "%Y-%m-%d %H:%M:%S")
    return (datetime.datetime.utcnow() - last_time).total_seconds()


def is_locked_out(username: str, ip: str) -> tuple[bool, int]:
    """
    بتتحقق لو الـ IP أو الـ username محظورين — بسياستين منفصلتين
    (نقطة 20: عشان مهاجم ميقدرش يقفل حساب حقيقي بـ 5 محاولات بس من غير
    ما يعرف كلمة السر - شوف الشرح فوق عند تعريف الثوابت).
    Returns: (locked: bool, remaining_seconds: int)
    """
    try:
        conn = _get_conn()
        username = username.strip().lower()

        # 1. فحص الـ IP (صارم وسريع - يوقف brute-force من مصدر واحد)
        ip_fails = _count_failures(conn, "ip_address", ip, IP_WINDOW_SECONDS)
        if ip_fails >= IP_MAX_ATTEMPTS:
            elapsed = _seconds_since_last_failure(conn, "ip_address", ip)
            remaining = int(IP_LOCKOUT_SECONDS - elapsed)
            if remaining > 0:
                conn.close()
                return True, remaining

        # 2. فحص الـ username (أوسع وأقل حدة - يحمي من هجوم موزّع بدون
        #    ما يقفل حساب حقيقي بسهولة زي ما كان بيحصل قبل كده)
        user_fails = _count_failures(conn, "username", username, ACCOUNT_WINDOW_SECONDS)
        if user_fails >= ACCOUNT_MAX_ATTEMPTS:
            elapsed = _seconds_since_last_failure(conn, "username", username)
            remaining = int(ACCOUNT_LOCKOUT_SECONDS - elapsed)
            conn.close()
            if remaining > 0:
                return True, remaining
            return False, 0

        conn.close()
        return False, 0

    except Exception as e:
        print(f"[auth] ⚠️ is_locked_out failed: {e}")
        return False, 0


def get_failed_attempts(username: str, ip: str) -> int:
    """
    بترجع عدد المحاولات الفاشلة الأخيرة (لاستخدامها في رسالة
    "متبقي X محاولات" على صفحة الـ login).

    === تعديل: كانت بتستخدم (username = ? OR ip_address = ?) مع بعض،
    وده بيدّي عدّ غير دقيق (ممكن يجمع محاولات IP تاني على نفس اليوزر
    مع محاولات نفس الـ IP على يوزرات تانية). دلوقتي بنفصل العدّين -
    نفس منطق is_locked_out بالظبط - ونرجّع الأكبر ===
    """
    try:
        conn = _get_conn()
        username = username.strip().lower()

        ip_fails = _count_failures(conn, "ip_address", ip, IP_WINDOW_SECONDS)
        account_fails = _count_failures(conn, "username", username, ACCOUNT_WINDOW_SECONDS)

        conn.close()
        return max(ip_fails, account_fails)
    except Exception:
        return 0


# ─────────────────────────────────────────
# Role-Based Access Control (RBAC)
# ─────────────────────────────────────────

ROLE_PERMISSIONS = {
    "admin":   {"view", "block_ip", "clear_logs", "manage_users", "export"},
    "analyst": {"view", "export"},
    "viewer":  {"view"},
}

def has_permission(username: str, permission: str) -> bool:
    """
    بتتحقق لو الـ user عنده صلاحية معينة.
    Usage: if not has_permission(session["username"], "block_ip"): return 403
    """
    role  = get_user_role(username)
    perms = ROLE_PERMISSIONS.get(role, set())
    return permission in perms


# ─────────────────────────────────────────
# Bootstrap: Admin User
# ─────────────────────────────────────────

def ensure_admin_exists():
    """
    بتتأكد إن في admin واحد على الأقل في DB.
    لو مفيش، بتنشئ الـ default admin — من environment variables لو
    متظبطة، وإلا بتولّد باسورد عشوائي قوي (مش قيمة ثابتة في الكود).
    بيتستدعى مرة واحدة عند تشغيل السيرفر.

    === تعديل (نقطة 21): كانت فيه باسورد افتراضية ثابتة في الكود نفسه
    ("Admin@Firewall2026") - وده مشكلة أمنية حقيقية مش مجرد تفصيلة:
    أي حد شاف الكود (على GitHub مثلًا) بيعرف كلمة سر الأدمن الافتراضية
    لأي نسخة من المشروع محدش غيّرها. الحل الاحترافي مش "نوقف البرنامج
    بالكامل" (ده هيبوظ أي demo سريع للدكتور من غير إعداد مسبق) ولا
    "نسيب باسورد ثابتة" (غير آمن) - الحل: نولّد باسورد عشوائي قوي لأول
    مرة بس، ونطبعها *مرة واحدة* في الـ console بوضوح شديد عشان تتحفظ.
    نفس النمط المستخدم في أدوات production حقيقية زي RabbitMQ وGitLab
    Omnibus لأول تشغيل.
    """
    import os
    import secrets as _secrets
    try:
        conn  = _get_conn()
        count = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = ?", ("admin",)
        ).fetchone()[0]
        conn.close()

        if count == 0:
            username = os.environ.get("ADMIN_USERNAME", "mostafa")
            password = os.environ.get("ADMIN_PASSWORD", "")
            generated = False

            if not password:
                # === تعديل: باسورد عشوائي قوي (16 حرف، مش قيمة ثابتة) ===
                password = _secrets.token_urlsafe(12)  # ~16 حرف base64-safe
                generated = True

            ok = create_user(username, password, role="admin")
            if ok:
                if generated:
                    print()
                    print("=" * 60)
                    print("   🔑 ADMIN ACCOUNT CREATED — SAVE THIS PASSWORD NOW")
                    print("=" * 60)
                    print(f"   Username: {username}")
                    print(f"   Password: {password}")
                    print("   هذه الرسالة مش هتتكرر تاني - لو ضاعت الباسورد، امسح")
                    print("   الـ user من users table وشغّل البرنامج تاني.")
                    print("   للإنتاج: ظبط ADMIN_USERNAME و ADMIN_PASSWORD كـ")
                    print("   environment variables قبل أول تشغيل بدل الاعتماد")
                    print("   على التوليد التلقائي.")
                    print("=" * 60)
                    print()
                else:
                    print(f"✅ [auth] Default admin created: {username} "
                          f"(من environment variables)")
    except Exception as e:
        print(f"[auth] ⚠️ ensure_admin_exists failed: {e}")
