from flask import Flask, render_template, request, redirect, url_for, session
from flask import jsonify # === إضافة جديدة: لدعم إرسال البيانات بصيغة JSON ===
import csv
import os
import sys
import io

# ============================================================
# FIX: Windows CMD/PowerShell encoding
# بيمنع ظهور الحروف العربية متقطعة في الـ Terminal
# ============================================================
if sys.platform == "win32":
    try:
        # إجبار الـ stdout و stderr على UTF-8
        sys.stdout = io.TextIOWrapper(
            sys.stdout.buffer,
            encoding="utf-8",
            errors="replace"
        )
        sys.stderr = io.TextIOWrapper(
            sys.stderr.buffer,
            encoding="utf-8",
            errors="replace"
        )
        # تغيير code page الـ Terminal لـ UTF-8
        import subprocess as _sp
        _sp.run(["chcp", "65001"], capture_output=True, shell=True)
    except Exception:
        pass  # لو فشل — مش هيوقف السيرفر


# ============================================================
# تحميل .env تلقائياً لو موجود
# ============================================================
def _load_env():
    env_path = os.path.join(os.path.dirname(__file__), ".env")
    if not os.path.exists(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
_load_env()

import threading
import time 
import sqlite3 
from scapy.all import sniff
from firewall import firewall_engine 
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

import secrets
from auth import (                         # FIX #15, #16
    verify_password, get_user, get_user_role,
    record_login_attempt, is_locked_out,
    get_failed_attempts, has_permission,
    ensure_admin_exists, update_last_login  # FIX #13
)
from logger import get_recent_events, get_stats_from_db, get_time_series  # FIX #18

app = Flask(__name__)
# === تعديل: كان بيتولّد مفتاح عشوائي جديد (secrets.token_hex(32)) في *كل*
# تشغيل للسيرفر - وده كان بيلغي كل الـ sessions القديمة تلقائيًا لما تعمل
# Ctrl+C وتشغّل تاني (المتصفح لسه معاه كوكي موقّعة بالمفتاح القديم، والسيرفر
# بقى عنده مفتاح جديد، فالتوقيع مبيتطابقش والفلاسك بيرفض الكوكي بصمت =
# 401 على كل الـ API لحد ما تعمل login تاني). ده بالظبط السبب اللي كنت
# شايفه بعد كل ريستارت.
#
# الحل: نفس الـ pattern المستخدم في notifier.py لمفتاح تشفير الإيميل -
# مفتاح عشوائي بيتولد *مرة واحدة بس* أول تشغيل، ويتحفظ في ملف محلي
# (.flask_secret_key)، وكل تشغيل جاي بيقرا نفس المفتاح بدل ما يولّد واحد
# جديد. النتيجة: الـ sessions بتفضل صالحة بين كل ريستارت، والمفتاح لسه
# عشوائي وآمن ومش مكتوب في الكود نفسه.
_SECRET_KEY_FILE = ".flask_secret_key"

def _get_or_create_secret_key():
    env_key = os.environ.get("FLASK_SECRET_KEY")
    if env_key:
        return env_key, "environment variable"

    if os.path.exists(_SECRET_KEY_FILE):
        try:
            with open(_SECRET_KEY_FILE, "r", encoding="utf-8") as f:
                saved_key = f.read().strip()
            if saved_key:
                return saved_key, "ملف محفوظ (.flask_secret_key)"
        except Exception as e:
            print(f"⚠️ [main.py] فشل قراءة {_SECRET_KEY_FILE}: {e}")

    new_key = secrets.token_hex(32)
    try:
        with open(_SECRET_KEY_FILE, "w", encoding="utf-8") as f:
            f.write(new_key)
    except Exception as e:
        print(f"⚠️ [main.py] فشل حفظ {_SECRET_KEY_FILE}: {e}")
    return new_key, "مفتاح عشوائي جديد (اتحفظ في .flask_secret_key)"

app.secret_key, _key_source = _get_or_create_secret_key()
if _key_source != "environment variable":
    print(f"ℹ️  [main.py] Session secret key من: {_key_source}")
    print("   (للإنتاج، ظبط FLASK_SECRET_KEY كـ environment variable بدل الاعتماد على الملف)")

# ============================================================
# === تعديل (نقطة 19): Session Cookie Security Flags ===
# الـ cookie الافتراضية في Flask ماعندهاش أي حماية إضافية. الإعدادات دي
# بتقفل 3 ثغرات معروفة:
#   HTTPONLY = True  → الـ JavaScript (حتى لو حصل XSS) مش يقدر يقرا الكوكي
#                       أصلاً (document.cookie مش هيشوفها) - طبقة حماية إضافية
#                       فوق إصلاحات XSS اللي عملناها في الداشبورد نفسه.
#   SAMESITE = "Lax"  → الكوكي متتبعتش مع requests جايه من مواقع تانية
#                       (CSRF protection إضافية فوق نظام الـ CSRF token
#                       اللي عندنا أصلاً - طبقتين أحسن من واحدة).
#   SECURE            → الكوكي تتبعت بس فوق HTTPS. بنفعّلها تلقائيًا لو
#                       المشروع شغال خلف HTTPS (عن طريق FORCE_HTTPS=1)،
#                       وسايبينها False افتراضيًا لأن المشروع بيشتغل على
#                       http://127.0.0.1 محليًا وقت الـ demo - لو خليتها
#                       True دايمًا، المتصفح هيرفض يبعت الكوكي خالص على
#                       HTTP وهتلاقي نفسك مش قادر تسجل دخول أصلًا.
# ============================================================
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get("FORCE_HTTPS", "0") == "1"
if not app.config['SESSION_COOKIE_SECURE']:
    print("ℹ️  [main.py] SESSION_COOKIE_SECURE=False (شغال على HTTP محلي).")
    print("   لو رفعت المشروع خلف HTTPS في بيئة حقيقية، ظبط FORCE_HTTPS=1")

CSV_FILE = 'firewall_report.csv'

# ============================================================
# === تعديل (نقطة 18): Flask-Limiter Storage Backend ===
#
# القرار الحالي: storage_uri="memory://"
#
# ليه ده مناسب للمشروع الحالي:
#   - المشروع بيشتغل بـ Flask worker واحد بس (app.run() العادي، مش
#     Gunicorn/uWSGI بعدة workers) - يعني الـ memory storage مضمون
#     تكون متسقة لأن كل الـ requests بتعدي على نفس الـ process.
#   - مفيش dependency إضافية (redis-py + Redis server) لازم تتثبت
#     وتتشغّل بس عشان الـ rate limiting - ده مناسب لمشروع تخرج بيتشغل
#     على جهاز واحد وقت الـ demo.
#
# ليه ده مش كافي لو المشروع اتحول لـ production حقيقي:
#   - لو شغّلت أكتر من worker/process (زي Gunicorn -w 4)، كل worker
#     هيبقى عنده نسخته الخاصة من الـ memory storage، فالـ rate limit
#     الحقيقي هيبقى (5 requests × عدد الـ workers) مش 5 فعليًا - المهاجم
#     يقدر يتحايل بسهولة بضرب الـ workers المختلفة.
#   - الـ memory storage بتتصفر لو السيرفر عمل restart.
#
# الحل لو المشروع اتحول لـ production: نفس السطر ده بس بـ Redis:
#   storage_uri="redis://localhost:6379"
# وده بيخلي كل الـ workers يشاركوا نفس عداد الـ rate limit.
#
# دلوقتي مفعّلين ده تلقائيًا لو لقينا REDIS_URL في الـ environment وredis
# متثبتة، وإلا بنكمل بـ memory:// عادي - مفيش داعي تغيّر حاجة يدوي.
# ============================================================
_storage_uri = "memory://"
_redis_url = os.environ.get("REDIS_URL")
if _redis_url:
    try:
        import redis as _redis_check  # بس عشان نتأكد إن المكتبة متثبتة
        _storage_uri = _redis_url
        print(f"✅ [main.py] Rate limiting بيستخدم Redis: {_redis_url}")
    except ImportError:
        print("⚠️ [main.py] REDIS_URL متظبطة بس مكتبة redis مش متثبتة "
              "(pip install redis) - رجعنا لـ memory:// مؤقتًا")

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["5 per second"],
    storage_uri=_storage_uri
)


# ============================================================
# === إضافة: حماية CSRF بسيطة (من غير مكتبة خارجية زي flask-wtf)
# أي POST request لازم يبعت الـ token اللي اتحط في الـ session وقت GET
# ============================================================
def get_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(16)
    return session['csrf_token']

app.jinja_env.globals['csrf_token'] = get_csrf_token

@app.before_request
def csrf_protect():
    if request.method == 'POST':
        token_in_session = session.get('csrf_token')
        # الفورمات العادية بتبعته كـ form field، والـ fetch/JSON بيبعته كـ header
        token_sent = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token')
        # استثناء /login: أول زيارة للموقع، الـ token اتولد وقت عرض login.html
        if not token_in_session or not token_sent or token_in_session != token_sent:
            return jsonify({"error": "Invalid or missing CSRF token"}), 403

@app.errorhandler(429)
def ratelimit_handler(e):
    current_time = time.strftime("%Y-%m-%d %H:%M:%S")
    dest_ip = "127.0.0.1"
    server_port = request.environ.get('SERVER_PORT', '5000')
    # === تعديل: كان بيكتب مباشرة في CSV بـ csv.writer يدوي، وده بايباس الـ
    # SQLite security_events تمامًا. النتيجة: الداشبورد (اللي بيقرا من SQLite)
    # مكنش بيعرض أحداث الـ DDoS خالص، بينما CSV/Analytics كانوا بيعرضوها.
    # log_data() بتكتب في المكانين مع بعض + بتضيف Reason و Severity صح ===
    from logger import log_data
    log_data(current_time, 'BLOCKED', request.remote_addr, dest_ip, server_port,
              reason="DDoS Rate Limit", severity="HIGH")
    print(f"🚨 DDoS Attack Detected from {request.remote_addr} — rate limited")
    try:
        from notifier import send_alert
        send_alert(request.remote_addr, reason="DDoS Rate Limit Triggered", blocked_count=1)
    except Exception:
        pass
    return "Rate limit exceeded - System Protected by Mostafa Firewall", 429

# ============================================================
# === تعديل (نقطة 26): Interface Selection ===
# لو الجهاز عليه أكتر من كارت شبكة (Wi-Fi + Ethernet + VPN + VirtualBox
# إلخ)، scapy كان بيختار واحد تلقائي ممكن ميكونش اللي إنت متوقعه -
# فتلاقي الفايروال "شغال" بس مش شايف أي traffic حقيقي. دلوقتي تقدر
# تحدد الكارت اللي عايزه صراحة عن طريق NETWORK_INTERFACE env var،
# ولو معينتهاش، بنطبع كل الكروت المتاحة عشان تختار بسهولة.
# ============================================================
def _get_network_interface():
    """
    بتختار الـ network interface التلقائي بشكل ذكي:
    1. لو NETWORK_INTERFACE متضبطة في .env → تستخدمها
    2. لو لأ → تدور على أحسن interface تلقائياً (Wi-Fi أو Ethernet)
    3. لو مش لاقية → ترجع None وتسيب Scapy يختار
    """
    # أولاً: ENV var من .env
    iface = os.environ.get("NETWORK_INTERFACE")
    if iface:
        print(f"🌐 [main.py] Interface: {iface}")
        return iface

    try:
        from scapy.all import get_if_list, get_if_addr
        available = get_if_list()

        # ترتيب الأولوية: Wi-Fi أولاً، بعدين Ethernet، بعدين أي حاجة
        priority_keywords = [
            "wi-fi", "wifi", "wlan", "wireless",
            "ethernet", "eth", "local area",
            "realtek", "intel", "broadcom"
        ]

        best = None
        for keyword in priority_keywords:
            for iface_name in available:
                if keyword.lower() in iface_name.lower():
                    # تحقق إن الـ interface عنده IP حقيقي
                    try:
                        ip = get_if_addr(iface_name)
                        if ip and ip != "0.0.0.0":
                            best = iface_name
                            break
                    except Exception:
                        continue
            if best:
                break

        # Loopback للـ localhost testing
        loopback = next(
            (i for i in available if "loopback" in i.lower() or "lo" == i.lower()),
            None
        )

        chosen = best or loopback
        if chosen:
            print(f"🌐 [main.py] Auto-selected interface: {chosen}")
        else:
            print(f"🌐 [main.py] Using default Scapy interface")
            print(f"   Available: {available[:3]}...")

        return chosen

    except Exception:
        return None


def start_firewall():
    print("🛡️ MOSTAFA FIREWALL IS WATCHING YOUR NETWORK...")
    iface = _get_network_interface()
    # === تعديل (نقطة 25): BPF filter="ip" - بيخلي الفلترة تحصل على مستوى
    # libpcap/kernel قبل ما الباكت يوصل لبايثون أصلًا، فبنوفر processing
    # على أي باكت مش IP (زي ARP، STP، إلخ) بدل ما نستقبله ونرفضه بايثون ===
    sniff(prn=firewall_engine, store=0, filter="ip", iface=iface)

@app.route('/')
@limiter.limit("5 per second")
def home():
    if session.get('logged_in'):
        return redirect(url_for('index'))
    return render_template('login.html')

@app.route('/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    username = (request.form.get('username') or "").strip().lower()
    password = request.form.get('password') or ""
    client_ip = request.remote_addr

    # FIX #16 — server-side lockout (مش session-based)
    locked, remaining = is_locked_out(username, client_ip)
    if locked:
        return render_template(
            'login.html',
            error=f"Too many failed attempts. Please wait {remaining} seconds."
        )

    # FIX #15 — التحقق من users table بدل hardcoded username
    if verify_password(username, password):
        record_login_attempt(username, client_ip, success=True)
        update_last_login(username)   # FIX #13
        # === تعديل (نقطة 19): session.clear() قبل ما ننشئ session جديدة -
        # بيمنع Session Fixation (لو حد عنده session id قديم من قبل الـ login
        # بأي طريقة، مش هيقدر يستخدمه بعد ما اليوزر يسجل دخول لأن الـ session
        # بتتصفّر تمامًا وتتجدد من الأول) ===
        session.clear()
        session['logged_in']  = True
        session['username']   = username
        session['role']       = get_user_role(username)
        return redirect(url_for('index'))
    else:
        record_login_attempt(username, client_ip, success=False)
        fails     = get_failed_attempts(username, client_ip)
        remaining = max(0, 5 - fails)
        if remaining == 0:
            return render_template(
                'login.html',
                error="Account locked for 30 seconds due to too many failed attempts."
            )
        return render_template(
            'login.html',
            error=f"Invalid credentials. {remaining} attempt(s) remaining."
        )

@app.route('/add_ip', methods=['POST'])
def add_ip():
    if not session.get('logged_in'):
        return redirect(url_for('home'))
    # === تعديل: كانت متاحة لأي user (حتى viewer قدر يعمل block لأي IP على
    # Windows Firewall الحقيقي!) - دلوقتي admin بس زي ما الـ RBAC بيقول ===
    if not has_permission(session.get('username'), 'block_ip'):
        return jsonify({"error": "Forbidden - Admins only"}), 403
    new_ip = request.form.get('ip_address')
    reason = request.form.get('reason', 'Manual Block from Dashboard')
    if new_ip:
        # === إضافة: التحقق من صحة الـ IP قبل التخزين ===
        import ipaddress as _ip
        try:
            _ip.ip_address(new_ip)
        except ValueError:
            print(f"⚠️ [add_ip] IP غير صالح تم رفضه: {new_ip}")
            return redirect(url_for('index'))
        try:
            conn = sqlite3.connect('firewall.db')
            cursor = conn.cursor()
            cursor.execute('INSERT INTO blacklist (ip_address, reason) VALUES (?, ?)', (new_ip, reason))
            conn.commit()
            conn.close()
            from blocker import block_ip_safe  # === تعديل: block_ip_safe بدل block_ip القديمة ===
            block_ip_safe(new_ip)
            print(f"✔️ IP {new_ip} blocked and saved successfully!")
        except Exception as e:
            print(f"⚠️ Error during blocking: {e}")
    return redirect(url_for('index'))


# ============================================================
# === إضافة (نقطة 27+28): Blacklist Management ===
# كان فيه BLOCK بس مفيش طريقة تشوف كل الـ IPs المحظورة في مكان واحد
# ولا تعمل UNBLOCK لو حصل false positive. دلوقتي صفحة كاملة لإدارة
# الـ blacklist: عرض كل الـ entries + IP جديد يدوي + Unblock.
# ============================================================
@app.route('/blacklist')
def blacklist_page():
    if not session.get('logged_in'):
        return redirect(url_for('home'))
    try:
        conn = sqlite3.connect('firewall.db')
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, ip_address, reason, timestamp AS added_at FROM blacklist ORDER BY id DESC"
        ).fetchall()
        conn.close()
        entries = [dict(r) for r in rows]
    except Exception as e:
        print(f"⚠️ [blacklist_page] {e}")
        entries = []

    can_manage = has_permission(session.get('username'), 'block_ip')
    return render_template('blacklist.html', entries=entries, can_manage=can_manage)


@app.route('/unblock_ip', methods=['POST'])
def unblock_ip_route():
    if not session.get('logged_in'):
        return redirect(url_for('home'))
    # === admin بس - نفس صلاحية block_ip (اللي يقدر يحظر، يقدر يفك الحظر) ===
    if not has_permission(session.get('username'), 'block_ip'):
        return jsonify({"error": "Forbidden - Admins only"}), 403

    entry_id = request.form.get('entry_id')
    ip = request.form.get('ip_address')
    if not ip:
        return redirect(url_for('blacklist_page'))

    try:
        # 1. مسح قواعد netsh + الشيل من الـ in-memory caches
        from blocker import unblock_ip
        unblock_ip(ip)

        # 2. مسح الصف من جدول blacklist في SQLite - مهم جدًا، لأن لو
        #    سبناه هيرجع يتحط في الـ cache تاني خلال 10 ثواني (cache.py
        #    بيعمل refresh دوري من نفس الجدول ده)
        conn = sqlite3.connect('firewall.db')
        if entry_id:
            conn.execute("DELETE FROM blacklist WHERE id = ?", (entry_id,))
        else:
            conn.execute("DELETE FROM blacklist WHERE ip_address = ?", (ip,))
        conn.commit()
        conn.close()
        print(f"✔️ IP {ip} unblocked and removed from blacklist by {session.get('username')}")
    except Exception as e:
        print(f"⚠️ Error during unblock: {e}")

    return redirect(url_for('blacklist_page'))

@app.route('/dashboard')
@limiter.limit("1 per second")
def index():
    if not session.get('logged_in'):
        return redirect(url_for('home'))

    # FIX #18 — بنجيب الإحصائيات والـ logs من SQLite بدل قراءة CSV كامل
    stats  = get_stats_from_db()
    logs   = get_recent_events(limit=20)

    total_count   = stats["total"]
    blocked_count = stats["blocked"]
    allowed_count = stats["allowed"]

    top_labels = [x["ip"]    for x in stats["top_ips"]]
    top_values = [x["count"] for x in stats["top_ips"]]

    # === تعديل (نقطة 5): كانت بتقرا CSV منفصل عن باقي الصفحة (اللي بقت SQLite)
    # - ده كان معناه إن حتى الصفحة الرئيسية نفسها فيها جزء SQLite وجزء CSV.
    # دلوقتي كل حاجة في /dashboard من SQLite بالظبط ===
    time_labels, attack_counts = get_time_series(minutes=6)

    return render_template(
        'index.html',
        logs=logs,
        total=total_count,
        blocked=blocked_count,
        allowed=allowed_count,
        attack_data=attack_counts,
        attack_labels=time_labels,
        top_labels=top_labels,
        top_values=top_values,
        user_role=session.get('role', 'viewer')
    )

@app.route('/logout', methods=['GET', 'POST'])
def logout():
    # FIX #12: قبلنا GET برضو للتوافق مع الـ links الموجودة، لكن الـ POST هو المفضّل
    # لأن state-changing actions المفروض تكون POST + CSRF protected
    session.clear()   # FIX: clear() بدل pop() واحدة عشان ننضف كل الـ session
    return redirect(url_for('home'))

# === إضافة للـ API الأساسي للداشبورد الأولى ===
@app.route('/api/stats')
@limiter.limit("30 per minute")  # FIX #11: منع DoS على الـ stats endpoint
def api_stats():
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized"}), 401

    # === تعديل جوهري (نقطة 5 - Dual Source of Truth):
    # كان بيقرا CSV كامل من الأول لآخره في كل request، بمنطق مختلف شوية عن
    # /dashboard (اللي بيستخدم SQLite). دلوقتي بيستخدم نفس الـ SQLite functions
    # بالظبط، فالأرقام هنا وفي /dashboard مستحيل تختلف - نفس المصدر بالظبط ===
    from logger import get_stats_from_db, get_time_series, get_recent_events

    stats = get_stats_from_db()
    time_labels, attack_counts = get_time_series(minutes=6)
    logs = get_recent_events(limit=20)  # already newest-first من الـ SQL query

    top_labels = [x["ip"] for x in stats["top_ips"]]
    top_values = [x["count"] for x in stats["top_ips"]]

    return jsonify({
        "total": stats["total"],
        "blocked": stats["blocked"],
        "allowed": stats["allowed"],
        "attack_data": attack_counts,
        "attack_labels": time_labels,
        "top_labels": top_labels,
        "top_values": top_values,
        "logs": logs
    })

# === الإضافات الجديدة لصفحة Analytics (أيقونات، بورتات، وإحصائيات متقدمة) ===

@app.route('/analytics')
def analytics_page():
    if not session.get('logged_in'):
        return redirect(url_for('home'))
    return render_template('analytics.html')

@app.route('/api/analytics_data')
def api_analytics_data():
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized"}), 401

    # === تعديل (نقطة 5): بدل قراءة CSV كامل بمنطق مستقل، بيستخدم دلوقتي
    # get_stats_from_db() اللي هي نفسها المستخدمة في /dashboard و /api/stats ===
    from logger import get_stats_from_db
    stats = get_stats_from_db()

    top_ips   = [(x["ip"], x["count"]) for x in stats["top_ips"]]
    top_ports = [(x["port"], x["count"]) for x in stats["top_ports"]]

    most_blocked_port = top_ports[0][0] if top_ports else "N/A"
    most_blocked_port_count = top_ports[0][1] if top_ports else 0
    top_attacker_ip = top_ips[0][0] if top_ips else "N/A"

    return jsonify({
        "total": stats["total"],
        "blocked": stats["blocked"],
        "allowed": stats["allowed"],
        "top_ips_labels": [x[0] for x in top_ips],
        "top_ips_data": [x[1] for x in top_ips],
        "top_ports_labels": [str(x[0]) for x in top_ports],
        "top_ports_data": [x[1] for x in top_ports],
        "most_blocked_port": f"Port {most_blocked_port}",
        "most_blocked_port_count": most_blocked_port_count,
        "top_attacker_ip": top_attacker_ip
    })
# ==============================================================================


# ============================================================
# WinDivert — Inline IPS (True Prevention)
# لو pydivert متثبتة → True Inline IPS
# لو مش متثبتة → Fallback تلقائي لـ Scapy
# ============================================================
try:
    from windivert_engine import start_windivert, WINDIVERT_AVAILABLE
except ImportError:
    WINDIVERT_AVAILABLE = False
    start_windivert = None


# ============================================================
# === إضافة: استخدام firewall_engine_fast بدل firewall_engine
# الكود الأصلي start_firewall فوق مش اتغير ===
# ============================================================
def start_firewall_fast():
    """نسخة محسّنة من start_firewall بتستخدم الـ cache"""
    try:
        from firewall import firewall_engine_fast
        from scapy.all import sniff
        print("🛡️ MOSTAFA FIREWALL (FAST MODE) IS WATCHING YOUR NETWORK...")
        iface = _get_network_interface()
        sniff(prn=firewall_engine_fast, store=0, filter="ip", iface=iface)
    except Exception as e:
        print(f"[main.py] Fast mode failed, falling back: {e}")
        start_firewall()


# ============================================================
# === إضافة جديدة: route لحذف كل اللوجز ===
# ============================================================
@app.route('/clear_logs', methods=['POST'])
def clear_logs():
    if not session.get('logged_in'):
        return redirect(url_for('home'))
    # === تعديل: كانت متاحة لأي user مسجل دخول (حتى viewer!) رغم إن RBAC
    # عندك أصلاً بيقول إن clear_logs صلاحية admin بس. دلوقتي بنستخدم has_permission فعليًا ===
    if not has_permission(session.get('username'), 'clear_logs'):
        return jsonify({"error": "Forbidden - Admins only"}), 403
    try:
        from logger import csv_lock, flush_pending
        # === تعديل (نقطة 17): لازم نفضي أي events متراكمة في الـ batch queue
        # الأول - قبل ما ندخل csv_lock - وإلا هتتكتب بعد الحذف وتظهر تاني ===
        flush_pending()
        with csv_lock:
            # === تعديل: الـ header كان لسه 5 أعمدة قديمة، بينما logger.py بقى بيكتب
            # 7 أعمدة (فيهم Reason و Severity). لو الملف اتمسح بالـ header القديم،
            # أول Reason/Severity هتتحسب Header صح بس هيبقى فيه mismatch مؤقت ===
            with open(CSV_FILE, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(["Time", "Action", "Source IP", "Destination IP", "Port", "Reason", "Severity"])
            with open('firewall_logs.txt', 'w', encoding='utf-8') as f:
                f.write('')
            # === تعديل: أهم حاجة - كان بيمسح CSV/TXT بس ومسيبش security_events في
            # SQLite، فالداشبورد (اللي بيقرا من SQLite دلوقتي) كان لسه بيعرض اللوجز
            # القديمة رغم إن اليوزر شاف "تم الحذف بنجاح" ===
            try:
                conn = sqlite3.connect('firewall.db')
                conn.execute("DELETE FROM security_events")
                conn.commit()
                conn.close()
            except Exception as e:
                print(f"⚠️ Error clearing SQLite security_events: {e}")
        print(f"🗑️ All logs cleared successfully by {session.get('username')}!")
    except Exception as e:
        print(f"⚠️ Error clearing logs: {e}")
    return redirect(url_for('index'))


# ============================================================
# === إضافات المستوى الثاني ===
# GeoIP + Email Alerts + PDF Export + WebSocket-style live API
# الكود الأصلي فوق مش اتغير خالص
# ============================================================

# --- WebSocket-style: live stats API محسّنة (بتقرأ آخر 500 سطر بس) ---
@app.route('/api/live_stats')
@limiter.limit("30 per minute")  # FIX #11
def api_live_stats():
    """نفس بيانات /api/stats بس مصمّمة للـ polling السريع - نفس المصدر بالظبط دلوقتي"""
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized"}), 401

    # === تعديل (نقطة 5): كانت بتقرا آخر 500 سطر من CSV بمنطق مستقل تمامًا عن
    # /api/stats، وده كان سبب رئيسي لتضارب الأرقام على الشاشة. دلوقتي نفس
    # الـ SQLite functions بالظبط - القيم مضمون تبقى متطابقة مع /api/stats ===
    from logger import get_stats_from_db, get_time_series, get_recent_blocked_window

    stats = get_stats_from_db()
    time_labels, attack_counts = get_time_series(minutes=6)
    top5 = [(x["ip"], x["count"]) for x in stats["top_ips"]]

    # === تعديل: DDoS alert time-based بقى SQL query مباشر على SQLite بدل ما
    # يقرا كل الـ logs في بايثون ويعمل parse لكل timestamp - أسرع وأدق ===
    try:
        recent_blocked, recent_top_ip = get_recent_blocked_window(seconds=30)
        if recent_blocked > 10 and recent_top_ip:
            from notifier import send_alert
            send_alert(recent_top_ip, reason="High Attack Volume (last 30s)", blocked_count=recent_blocked)
    except Exception:
        pass

    return jsonify({
        "total": stats["total"], "blocked": stats["blocked"], "allowed": stats["allowed"],
        "attack_data": attack_counts, "attack_labels": time_labels,
        "top_labels": [x[0] for x in top5],
        "top_values": [x[1] for x in top5],
    })

# --- GeoIP API ---
@app.route('/api/geoip_data')
def api_geoip_data():
    """بترجع مواقع الـ IPs المهاجمة على الخريطة"""
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized"}), 401
    try:
        from geoip import get_top_attack_locations
        locations = get_top_attack_locations(CSV_FILE, limit=20)
        return jsonify({"locations": locations})
    except Exception as e:
        return jsonify({"locations": [], "error": str(e)})

# --- Email Alert Settings ---
@app.route('/api/set_email', methods=['POST'])
def set_email():
    """بتضبط إعدادات الـ email alert من الداشبورد"""
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized"}), 401
    # === تعديل: أي user مسجل دخول كان يقدر يغيّر إعدادات الإيميل بتاعت
    # كل التنبيهات في المشروع (حتى لو مش admin) - دلوقتي admin بس ===
    if not has_permission(session.get('username'), 'manage_users'):
        return jsonify({"error": "Forbidden - Admins only"}), 403
    try:
        import notifier
        data = request.get_json(silent=True) or {}
        sender   = (data.get("sender") or "").strip()
        password = (data.get("password") or "").strip()
        receiver = (data.get("receiver") or "").strip()
        enabled  = bool(data.get("enabled", False))

        # === تعديل: validation حقيقي بدل تخزين أي حاجة زي ما هي ===
        if enabled:
            if "@" not in sender or "." not in sender.split("@")[-1]:
                return jsonify({"error": "بريد المرسل غير صالح"}), 400
            if "@" not in receiver or "." not in receiver.split("@")[-1]:
                return jsonify({"error": "بريد المستقبل غير صالح"}), 400
            if not password:
                return jsonify({"error": "كلمة السر مطلوبة"}), 400

        notifier.EMAIL_SENDER   = sender or notifier.EMAIL_SENDER
        notifier.EMAIL_PASSWORD = password or notifier.EMAIL_PASSWORD
        notifier.EMAIL_RECEIVER = receiver or notifier.EMAIL_RECEIVER
        notifier.EMAIL_ENABLED  = enabled
        notifier.save_email_config()
        return jsonify({"status": "ok", "enabled": notifier.EMAIL_ENABLED})
    except Exception as e:
        return jsonify({"error": str(e)})

# --- Recent Alerts API ---
@app.route('/api/alerts')
def api_alerts():
    """بترجع آخر الإنذارات للداشبورد"""
    if not session.get('logged_in'):
        return jsonify({"alerts": []})
    try:
        from notifier import get_recent_alerts
        return jsonify({"alerts": get_recent_alerts()})
    except Exception:
        return jsonify({"alerts": []})

# --- PDF/HTML Report ---
@app.route('/report')
def report_page():
    """بتولد تقرير HTML كامل تقدر تطبعه كـ PDF"""
    if not session.get('logged_in'):
        return redirect(url_for('home'))
    from pdf_export import generate_report_html
    html = generate_report_html(CSV_FILE)
    return html


# ============================================================
# Anomaly Detection + Threat Intelligence API routes
# ============================================================

@app.route('/api/anomaly_stats')
@limiter.limit("30 per minute")
def api_anomaly_stats():
    """إحصائيات الـ Anomaly Detection للداشبورد"""
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized"}), 401
    try:
        from anomaly import anomaly_detector
        return jsonify(anomaly_detector.get_stats())
    except ImportError:
        return jsonify({"enabled": False})

@app.route('/api/threat_stats')
@limiter.limit("30 per minute")
def api_threat_stats():
    """إحصائيات الـ Threat Intelligence للداشبورد"""
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized"}), 401
    try:
        from threat_intel import threat_intel
        return jsonify({
            "stats":  threat_intel.get_stats(),
            "recent": threat_intel.get_recent_threats(limit=5)
        })
    except ImportError:
        return jsonify({"enabled": False})

@app.route('/api/set_abuseipdb', methods=['POST'])
def api_set_abuseipdb():
    """ضبط AbuseIPDB API key من الداشبورد"""
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized"}), 401
    try:
        import threat_intel as ti_module
        data = request.get_json()
        api_key = data.get("api_key", "").strip()
        threshold = int(data.get("threshold", 25))
        if api_key:
            ti_module.ABUSEIPDB_API_KEY    = api_key
            ti_module.ABUSE_SCORE_THRESHOLD = threshold
            os.environ["ABUSEIPDB_API_KEY"] = api_key
            return jsonify({"status": "ok", "message": "AbuseIPDB key set successfully"})
        return jsonify({"status": "error", "message": "Empty API key"})
    except Exception as e:
        return jsonify({"error": str(e)})


@app.route('/api/prevention_stats')
@limiter.limit("30 per minute")
def api_prevention_stats():
    """إحصائيات الـ Prevention Engine للداشبورد"""
    if not session.get('logged_in'):
        return jsonify({"error": "Unauthorized"}), 401
    try:
        conn = sqlite3.connect('firewall.db')
        total = conn.execute(
            "SELECT COUNT(*) FROM prevention_events"
        ).fetchone()[0]
        by_type = conn.execute(
            """SELECT prevention_type, COUNT(*) as cnt
               FROM prevention_events
               GROUP BY prevention_type
               ORDER BY cnt DESC"""
        ).fetchall()
        recent = conn.execute(
            """SELECT timestamp, src_ip, prevention_type, reason, severity
               FROM prevention_events
               ORDER BY id DESC LIMIT 10"""
        ).fetchall()
        conn.close()
        return jsonify({
            "total_prevented": total,
            "by_type": [{"type": r[0], "count": r[1]} for r in by_type],
            "recent":  [{"time": r[0], "ip": r[1], "type": r[2],
                         "reason": r[3], "severity": r[4]} for r in recent],
        })
    except Exception as e:
        return jsonify({"error": str(e)})


# ============================================================
# Reset Stats Route — لمسح الـ legacy data قبل الـ demo
# ============================================================
@app.route('/reset_stats', methods=['POST'])
def reset_stats():
    """بتمسح كل الـ events القديمة عشان تبدأ demo نضيف"""
    if not session.get('logged_in'):
        return redirect(url_for('home'))
    if session.get('role') != 'admin':
        return jsonify({"error": "Admin only"}), 403
    try:
        import sqlite3 as _sq3
        conn = _sq3.connect('firewall.db')
        conn.execute("DELETE FROM security_events")
        conn.execute("DELETE FROM prevention_events")
        conn.execute("DELETE FROM active_blocks WHERE source != 'manual'")
        conn.commit()
        conn.close()
        # مسح CSV
        with open(CSV_FILE, 'w', newline='', encoding='utf-8') as f:
            import csv as _csv
            writer = _csv.writer(f)
            writer.writerow(["Time", "Action", "Source IP", "Destination IP",
                             "Port", "Reason", "Severity"])
        # مسح TXT
        open('firewall_logs.txt', 'w').close()
        print("🔄 [main.py] Stats reset successfully")
        return redirect(url_for('index'))
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    from db_setup import init_db
    from werkzeug.security import generate_password_hash as _gph
    init_db()

    # Auto-create/update admin — username: mostafa | password: admin123
    try:
        import sqlite3 as _sq
        _conn = _sq.connect('firewall.db')
        _hash = _gph('admin123')
        _exists = _conn.execute(
            "SELECT COUNT(*) FROM users WHERE username='mostafa'"
        ).fetchone()[0]
        if _exists:
            _conn.execute(
                "UPDATE users SET password_hash=?, role='admin' WHERE username='mostafa'",
                (_hash,)
            )
        else:
            _conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?,?,?)",
                ('mostafa', _hash, 'admin')
            )
        _conn.commit()
        _conn.close()
        print("✅ Admin ready — Username: mostafa | Password: admin123")
    except Exception as _e:
        print(f"⚠️ Admin setup: {_e}")
        ensure_admin_exists()

    # === تعديل (نقطة 11): فحص جاهزية النظام قبل ما نبدأ - بدل ما نكتشف إن
    # الحظر مش شغال بعد فوات الأوان (زي مشكلة صلاحيات Administrator اللي
    # كانت بتفشل بصمت جوه netsh) ===
    from startup_check import run_readiness_check
    run_readiness_check()

    # === تعديل (نقطة 16): تشغيل تنظيف السجلات القديمة تلقائيًا كل 24 ساعة
    # في الخلفية - بدل ما جدول security_events يكبر للأبد من غير حد ===
    from logger import start_retention_scheduler, cleanup_old_events, start_batch_logger
    cleanup_old_events()          # تنظيف فوري مرة عند بدء التشغيل
    start_retention_scheduler(interval_hours=24)
    # === تعديل (نقطة 17): تشغيل الـ batch writer thread - لازم يبدأ قبل
    # ما الفايروال يبدأ يستقبل باكتات، وإلا الـ ALLOWED events هتتراكم
    # في الـ queue من غير حد يفضّيها ===
    start_batch_logger()
    # FIX #9: GeoIP background worker
    from geoip import start_geoip_worker
    start_geoip_worker()
    # FIX #5 #6: Block expiry + load persistent blocks
    from blocker import start_block_cleanup_scheduler, load_active_blocks_to_cache
    load_active_blocks_to_cache()
    start_block_cleanup_scheduler(interval_minutes=5)

    # === تعديل: استخدام fast mode فعليًا (اللي بيستخدم الـ cache) بدل النسخة البطيئة ===
    # ============================================================
    # تشغيل الـ IPS Engine — WinDivert أولاً (True Inline)، Scapy كـ fallback
    # ============================================================
    if WINDIVERT_AVAILABLE:
        print("🛡️ [main.py] WinDivert available — starting True Inline IPS")
        wd_thread = start_windivert(daemon=True)
        if wd_thread:
            firewall_thread = wd_thread
            print("✅ [main.py] Inline IPS active — packets intercepted BEFORE reaching app")
        else:
            print("⚠️ [main.py] WinDivert failed — falling back to Scapy")
            firewall_thread = threading.Thread(target=start_firewall_fast, daemon=True)
            firewall_thread.start()
    else:
        print("🛡️ [main.py] Using Scapy engine (detect-then-block mode)")
        firewall_thread = threading.Thread(target=start_firewall_fast, daemon=True)
        firewall_thread.start()
    print("🚀 MOSTAFA DASHBOARD STARTING ON http://127.0.0.1:5000")
    # === تعديل: debug=True بيفتح Werkzeug interactive debugger - لو حد قدر يوصل
    # للسيرفر عن بعد ده بيدّيه remote code execution كامل. خليها False دايمًا،
    # ولو محتاج auto-reload وقت التطوير استخدم use_reloader=True بدل debug=True.
    app.run(debug=False, use_reloader=False)