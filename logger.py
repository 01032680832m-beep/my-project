import csv
import os
import sqlite3
import threading
import queue
import time as _time
from datetime import datetime as _dt, timedelta as _td

# ============================================================
# logger.py
# بيسجل كل event في مكانين:
#   1. SQLite security_events — للـ queries السريعة والـ analytics
#   2. CSV firewall_report    — للتوافق مع باقي الكود والـ export
# ============================================================

# Lock مشترك يحمي الكتابة في CSV و DB من race conditions
# (بيتستخدم برضو في main.py's clear_logs)
csv_lock = threading.Lock()

# DB connection بيتفتح مرة واحدة per-thread (thread-local)
_local = threading.local()

# ============================================================
# === تعديل (نقطة 17): Batch Logging للـ ALLOWED events ===
#
# المشكلة: كل packet (حتى الـ ALLOWED العادي) كان بيعمل:
#   SQLite INSERT + commit  →  CSV open/write/close  →  TXT open/write/close
# ده معناه 3 عمليات disk I/O لكل packet - على جهاز فيه traffic عالي
# (آلاف packets/sec)، الـ firewall نفسه بيبقى الـ bottleneck.
#
# الحل: Queue + Batch Writer Thread
#   BLOCKED events (قليلة العدد، مهمة جدًا) → لسه بتتكتب فورًا بالكامل
#   (Full forensic event) - مفيش تأخير خالص، عشان دي أهم بيانات في المشروع.
#
#   ALLOWED events (كتيرة جدًا، أقل أهمية فرديًا) → بتتحط في queue في
#   الذاكرة (عملية سريعة جدًا، مفيش disk I/O)، وthread منفصل في الخلفية
#   بيجمعهم في batches (لحد BATCH_SIZE أو كل BATCH_INTERVAL ثانية أيهما
#   الأول) ويكتبهم كلهم مرة واحدة بـ executemany() - ده بيقلل عدد
#   عمليات الـ disk I/O بمعدل كبير (مثلاً 200 packet = عملية كتابة
#   واحدة بدل 200).
#
#   Architecture: Capture Thread → process_packet() → Queue → Batch
#   Writer Thread (كل 2 ثانية أو 200 event) → SQLite/CSV
# ============================================================
_allowed_queue = queue.Queue()
BATCH_SIZE     = 200   # اكتب فورًا لو الـ queue وصلت للعدد ده
BATCH_INTERVAL = 2.0    # أو كل ثانيتين، أيهما الأول

# ============================================================
# === تعديل (نقطة 16): Retention Policy ===
# المشروع كان بيسجل كل packet (BLOCKED وALLOWED) في SQLite للأبد من غير
# أي تنظيف - على جهاز فيه traffic عالي، الجدول ممكن يوصل لملايين الصفوف
# خلال أيام، وده هيبطّئ كل query في الداشبورد تدريجيًا. الحل: سياسة احتفاظ
# بسيطة - نمسح الأحداث الأقدم من N يوم، ونحدد أقصى عدد صفوف كـ safety net.
# ============================================================
RETENTION_DAYS = 30            # احتفظ بآخر 30 يوم بس
MAX_EVENTS = 1_000_000          # سقف أمان حتى لو التاريخ قريب لكن الحجم كبير جدًا


def cleanup_old_events(days=RETENTION_DAYS, max_events=MAX_EVENTS):
    """
    بتمسح الأحداث الأقدم من `days` يوم من security_events، وبرضو بتفرض
    سقف أقصى `max_events` صف لو الجدول كبر أوي حتى لو كله حديث.
    آمنة تتنادى أكتر من مرة (idempotent) - لو مفيش حاجة تتمسح، متعملش حاجة.
    """
    try:
        conn = sqlite3.connect("firewall.db")
        cutoff = (_dt.now() - _td(days=days)).strftime("%Y-%m-%d %H:%M:%S")

        deleted_by_age = conn.execute(
            "DELETE FROM security_events WHERE timestamp < ?", (cutoff,)
        ).rowcount

        # لو لسه الجدول أكبر من الحد الأقصى، امسح الأقدم لحد ما نوصل للحد
        total = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
        deleted_by_cap = 0
        if total > max_events:
            excess = total - max_events
            conn.execute(
                """DELETE FROM security_events WHERE id IN (
                       SELECT id FROM security_events ORDER BY id ASC LIMIT ?
                   )""",
                (excess,)
            )
            deleted_by_cap = excess

        conn.commit()
        conn.close()

        if deleted_by_age or deleted_by_cap:
            print(f"🧹 [logger] Retention cleanup: "
                  f"{deleted_by_age} حدث أقدم من {days} يوم + "
                  f"{deleted_by_cap} حدث زيادة عن الحد الأقصى ({max_events}) اتمسحوا")
    except Exception as e:
        print(f"[logger] ⚠️ cleanup_old_events failed: {e}")


def start_retention_scheduler(interval_hours=24):
    """
    بتشغّل cleanup_old_events() مرة كل `interval_hours` ساعة في الخلفية،
    من غير ما تحتاج مكتبة scheduling خارجية (زي APScheduler).
    """
    def _loop():
        while True:
            cleanup_old_events()
            _time.sleep(interval_hours * 3600)

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return t


def _get_db_conn():
    """Thread-local SQLite connection — كل thread عنده connection منفصل"""
    if not hasattr(_local, "conn") or _local.conn is None:
        try:
            _local.conn = sqlite3.connect("firewall.db", check_same_thread=False)
            _local.conn.execute("PRAGMA journal_mode=WAL")   # أداء أفضل مع كذا writer
            _local.conn.execute("PRAGMA synchronous=NORMAL")
        except Exception as e:
            print(f"[logger] ⚠️ DB connection failed: {e}")
            _local.conn = None
    return _local.conn

def log_data(timestamp, status, src, dst, port, reason="", severity="INFO"):
    """
    بتسجل event واحد.

    === تعديل (نقطة 17): ===
    BLOCKED → تُكتب فورًا وبالكامل (SQLite+CSV+TXT) - forensic event مهم.
    ALLOWED → تتحط في queue وتتكتب batch من thread منفصل - أداء أعلى.

    Parameters:
        timestamp : str  — وقت الحدث "%Y-%m-%d %H:%M:%S"
        status    : str  — "BLOCKED" | "ALLOWED"
        src       : str  — Source IP
        dst       : str  — Destination IP
        port      : str  — Port number أو "N/A"
        reason    : str  — سبب الحدث (SQL Injection, XSS, إلخ)
        severity  : str  — CRITICAL | HIGH | MEDIUM | LOW | INFO
    """
    if status == "BLOCKED":
        with csv_lock:
            _write_to_db(timestamp, status, src, dst, port, reason, severity)
            _write_to_csv(timestamp, status, src, dst, port, reason, severity)
            _write_to_txt(timestamp, status, src, dst, port, reason, severity)
    else:
        # === تعديل: مجرد put() على queue - عملية سريعة جدًا في الذاكرة،
        # مفيش أي disk I/O هنا خالص، فمعالجة الباكت مبتتأخرش ===
        _allowed_queue.put((timestamp, status, src, dst, port, reason, severity))


def _flush_batch(batch):
    """بتكتب مجموعة events مرة واحدة (SQLite executemany + CSV bulk write)"""
    if not batch:
        return
    with csv_lock:
        # --- SQLite: INSERT واحد لكل الـ batch بدل INSERT لكل صف ---
        try:
            conn = _get_db_conn()
            if conn:
                conn.executemany(
                    """INSERT INTO security_events
                       (timestamp, action, source_ip, dest_ip, port, reason, severity)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    batch
                )
                conn.commit()
        except Exception as e:
            print(f"[logger] ⚠️ batch DB write failed: {e}")

        # --- CSV: فتح/قفل مرة واحدة لكل الـ batch بدل كل صف ---
        try:
            csv_file = "firewall_report.csv"
            file_exists = os.path.isfile(csv_file)
            with open(csv_file, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                if not file_exists:
                    writer.writerow([
                        "Time", "Action", "Source IP",
                        "Destination IP", "Port", "Reason", "Severity"
                    ])
                writer.writerows(batch)
        except Exception as e:
            print(f"[logger] ⚠️ batch CSV write failed: {e}")

        # --- TXT: نفس الفكرة ---
        try:
            with open("firewall_logs.txt", "a", encoding="utf-8") as f:
                for (timestamp, status, src, dst, port, reason, severity) in batch:
                    f.write(
                        f"[{timestamp}] [{severity}] {status} | "
                        f"{src} -> {dst} | Port: {port} | {reason}\n"
                    )
        except Exception as e:
            print(f"[logger] ⚠️ batch TXT write failed: {e}")


def _batch_writer_loop():
    """بتشتغل في الخلفية على طول - بتجمع الـ ALLOWED events وتكتبهم batch"""
    while True:
        batch = []
        deadline = _time.time() + BATCH_INTERVAL
        while len(batch) < BATCH_SIZE:
            timeout = deadline - _time.time()
            if timeout <= 0:
                break
            try:
                item = _allowed_queue.get(timeout=timeout)
                batch.append(item)
            except queue.Empty:
                break
        if batch:
            _flush_batch(batch)


def start_batch_logger():
    """بتبدأ الـ batch writer thread - لازم تتنادى مرة واحدة عند بدء التشغيل"""
    t = threading.Thread(target=_batch_writer_loop, daemon=True)
    t.start()
    print(f"✅ [logger] Batch logger started "
          f"(batch_size={BATCH_SIZE}, interval={BATCH_INTERVAL}s)")
    return t


def flush_pending():
    """
    بتفضي أي ALLOWED events لسه قاعدة في الـ queue وتكتبها فورًا.
    === تعديل (نقطة 17): مهم تتنادى قبل clear_logs() - وإلا events كانت
    في الـ queue وقت الحذف هتتكتب بعد الحذف وتظهر وكأنها "رجعت تاني"
    رغم إن اليوزر شاف رسالة "تم الحذف بنجاح". لازم تتنادى من برّه أي
    كود بيمسك csv_lock (زي clear_logs) عشان الـ Lock مش reentrant.
    """
    batch = []
    while True:
        try:
            batch.append(_allowed_queue.get_nowait())
        except queue.Empty:
            break
    if batch:
        _flush_batch(batch)

def _write_to_db(timestamp, status, src, dst, port, reason, severity):
    """يكتب في security_events table"""
    try:
        conn = _get_db_conn()
        if conn is None:
            return
        conn.execute(
            """INSERT INTO security_events
               (timestamp, action, source_ip, dest_ip, port, reason, severity)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (timestamp, status, src, dst, str(port), reason, severity)
        )
        conn.commit()
    except Exception as e:
        print(f"[logger] ⚠️ DB write failed: {e}")

def _write_to_csv(timestamp, status, src, dst, port, reason, severity):
    """يكتب في firewall_report.csv — للتوافق مع الكود الموجود"""
    csv_file = "firewall_report.csv"
    file_exists = os.path.isfile(csv_file)
    try:
        with open(csv_file, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow([
                    "Time", "Action", "Source IP",
                    "Destination IP", "Port", "Reason", "Severity"
                ])
            writer.writerow([timestamp, status, src, dst, port, reason, severity])
    except Exception as e:
        print(f"[logger] ⚠️ CSV write failed: {e}")

def _write_to_txt(timestamp, status, src, dst, port, reason, severity):
    """يكتب في firewall_logs.txt — للمراجعة السريعة"""
    try:
        entry = (
            f"[{timestamp}] [{severity}] {status} | "
            f"{src} -> {dst} | Port: {port} | {reason}\n"
        )
        with open("firewall_logs.txt", "a", encoding="utf-8") as f:
            f.write(entry)
    except Exception as e:
        print(f"[logger] ⚠️ TXT write failed: {e}")

def get_recent_events(limit=20, action=None, severity=None):
    """
    بترجع آخر الأحداث من SQLite بدل قراءة CSV كامل.
    بتستخدمها في /dashboard بدل all_logs = list(reader).

    Parameters:
        limit    : int  — عدد الأحداث (default 20)
        action   : str  — فلتر: "BLOCKED" | "ALLOWED" | None (الكل)
        severity : str  — فلتر: "CRITICAL" | "HIGH" | إلخ | None (الكل)

    Returns:
        list of dict — كل dict فيه نفس keys الـ CSV
    """
    try:
        conn = sqlite3.connect("firewall.db")
        conn.row_factory = sqlite3.Row

        query  = "SELECT * FROM security_events"
        params = []
        conditions = []

        if action:
            conditions.append("action = ?")
            params.append(action)
        if severity:
            conditions.append("severity = ?")
            params.append(severity)
        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(query, params).fetchall()
        conn.close()

        return [
            {
                "Time":           r["timestamp"],
                "Action":         r["action"],
                "Source IP":      r["source_ip"],
                "Destination IP": r["dest_ip"] or "",
                "Port":           r["port"] or "N/A",
                "Reason":         r["reason"] or "",
                "Severity":       r["severity"] or "INFO",
            }
            for r in rows
        ]
    except Exception as e:
        print(f"[logger] ⚠️ DB read failed: {e}")
        return []

def get_stats_from_db():
    """
    بترجع إحصائيات سريعة من SQLite بدل قراءة CSV كامل.
    Returns: dict فيه total, blocked, allowed, top_ips, top_ports
    """
    try:
        conn = sqlite3.connect("firewall.db")

        total   = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
        blocked = conn.execute(
            "SELECT COUNT(*) FROM security_events WHERE action='BLOCKED'"
        ).fetchone()[0]
        allowed = conn.execute(
            "SELECT COUNT(*) FROM security_events WHERE action='ALLOWED'"
        ).fetchone()[0]

        top_ips = conn.execute(
            """SELECT source_ip, COUNT(*) as cnt
               FROM security_events WHERE action='BLOCKED'
               GROUP BY source_ip ORDER BY cnt DESC LIMIT 5"""
        ).fetchall()

        top_ports = conn.execute(
            """SELECT port, COUNT(*) as cnt
               FROM security_events
               WHERE action='BLOCKED' AND port != 'N/A'
               GROUP BY port ORDER BY cnt DESC LIMIT 5"""
        ).fetchall()

        top_reasons = conn.execute(
            """SELECT reason, COUNT(*) as cnt
               FROM security_events WHERE action='BLOCKED'
               GROUP BY reason ORDER BY cnt DESC LIMIT 5"""
        ).fetchall()

        conn.close()

        return {
            "total":       total,
            "blocked":     blocked,
            "allowed":     allowed,
            "top_ips":     [{"ip": r[0], "count": r[1]} for r in top_ips],
            "top_ports":   [{"port": r[0], "count": r[1]} for r in top_ports],
            "top_reasons": [{"reason": r[0], "count": r[1]} for r in top_reasons],
        }
    except Exception as e:
        print(f"[logger] ⚠️ DB stats failed: {e}")
        return {"total": 0, "blocked": 0, "allowed": 0,
                "top_ips": [], "top_ports": [], "top_reasons": []}


# ============================================================
# === إضافة: نقطة 5 - توحيد مصدر البيانات (SQLite بدل CSV)
# الـ functions دي بتخلي /api/stats و /api/analytics_data و GeoIP و
# PDF report كلهم يقروا من نفس مكان الداشبورد الأساسي (SQLite) بدل
# ما كل واحد فيهم يقرا CSV لوحده بمنطق مختلف شوية عن التاني - وده كان
# سبب رئيسي لاختلاف الأرقام بين الصفحات المختلفة في المشروع.
# ============================================================

def get_time_series(minutes=6):
    """
    بترجع (labels, counts) لعدد الـ BLOCKED مجمّعين حسب آخر N دقيقة - للـ chart.
    بديل عن قراءة الـ CSV وعمل groupby يدوي في main.py.
    """
    try:
        conn = sqlite3.connect("firewall.db")
        # substr(timestamp, 12, 5) بتاخد "HH:MM" من "YYYY-MM-DD HH:MM:SS"
        rows = conn.execute(
            """SELECT substr(timestamp, 12, 5) as minute, COUNT(*) as cnt
               FROM security_events
               WHERE action = 'BLOCKED' AND length(timestamp) >= 16
               GROUP BY minute
               ORDER BY minute DESC
               LIMIT ?""",
            (minutes,)
        ).fetchall()
        conn.close()
        rows = list(reversed(rows))  # من الأقدم للأحدث
        if not rows:
            return ["--:--"] * minutes, [0] * minutes
        return [r[0] for r in rows], [r[1] for r in rows]
    except Exception as e:
        print(f"[logger] ⚠️ get_time_series failed: {e}")
        return ["--:--"] * minutes, [0] * minutes


def get_recent_blocked_window(seconds=30):
    """
    بترجع (count, top_ip) لعدد أحداث BLOCKED في آخر N ثانية فعليًا
    (مش آخر N سطر تاريخيين) - مستخدمة في الـ DDoS time-based alert.
    """
    try:
        conn = sqlite3.connect("firewall.db")
        cutoff = _dt.now() - _td(seconds=seconds)
        cutoff_str = cutoff.strftime("%Y-%m-%d %H:%M:%S")
        total = conn.execute(
            "SELECT COUNT(*) FROM security_events WHERE action='BLOCKED' AND timestamp > ?",
            (cutoff_str,)
        ).fetchone()[0]
        top = conn.execute(
            """SELECT source_ip, COUNT(*) as cnt FROM security_events
               WHERE action='BLOCKED' AND timestamp > ?
               GROUP BY source_ip ORDER BY cnt DESC LIMIT 1""",
            (cutoff_str,)
        ).fetchone()
        conn.close()
        return total, (top[0] if top else None)
    except Exception as e:
        print(f"[logger] ⚠️ get_recent_blocked_window failed: {e}")
        return 0, None


def get_top_blocked_ips(limit=20):
    """بترجع [(ip, count), ...] لأعلى IPs بلوك - مستخدمة في GeoIP"""
    try:
        conn = sqlite3.connect("firewall.db")
        rows = conn.execute(
            """SELECT source_ip, COUNT(*) as cnt FROM security_events
               WHERE action='BLOCKED' GROUP BY source_ip
               ORDER BY cnt DESC LIMIT ?""",
            (limit,)
        ).fetchall()
        conn.close()
        return [(r[0], r[1]) for r in rows]
    except Exception as e:
        print(f"[logger] ⚠️ get_top_blocked_ips failed: {e}")
        return []
