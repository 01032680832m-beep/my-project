import sqlite3
import os

# ============================================================
# db_setup.py — إعداد قاعدة البيانات
# Tables:
#   blacklist       — IPs المحظورة يدوياً
#   security_events — سجل كل الأحداث (بديل احترافي عن CSV)
#   users           — جدول المستخدمين (FIX #15)
#   login_attempts  — محاولات تسجيل الدخول server-side (FIX #16)
# ============================================================

def init_db():
    conn = sqlite3.connect('firewall.db')
    cursor = conn.cursor()

    # --- جدول الـ Blacklist ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS blacklist (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT    UNIQUE NOT NULL,
            reason     TEXT,
            timestamp  DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # --- FIX #18: جدول الأحداث الأمنية (بديل CSV) ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT    NOT NULL,
            action      TEXT    NOT NULL,
            source_ip   TEXT    NOT NULL,
            dest_ip     TEXT,
            port        TEXT,
            reason      TEXT    DEFAULT '',
            severity    TEXT    DEFAULT 'INFO',
            created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_action
        ON security_events(action)
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_source_ip
        ON security_events(source_ip)
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_events_timestamp
        ON security_events(timestamp)
    """)

    # --- FIX #15: جدول المستخدمين ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT    UNIQUE NOT NULL,
            password_hash TEXT    NOT NULL,
            role          TEXT    DEFAULT 'viewer',
            created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_login    DATETIME
        )
    """)

    # --- FIX #16: جدول محاولات تسجيل الدخول (server-side lockout) ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            username     TEXT    NOT NULL,
            ip_address   TEXT    NOT NULL,
            success      INTEGER DEFAULT 0,
            attempted_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_login_username
        ON login_attempts(username, attempted_at)
    """)


    # --- FIX #5 #6: جدول الحظر التلقائي مع انتهاء الصلاحية ---
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS active_blocks (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address  TEXT    NOT NULL UNIQUE,
            reason      TEXT    DEFAULT '',
            severity    TEXT    DEFAULT 'MEDIUM',
            direction   TEXT    DEFAULT 'INBOUND',
            source      TEXT    DEFAULT 'auto',
            expires_at  DATETIME,
            created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_blocks_ip
        ON active_blocks(ip_address)
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_blocks_expires
        ON active_blocks(expires_at)
    """)

    # Prevention Events — لتتبع أحداث الـ Prevention Engine
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS prevention_events (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp       TEXT    NOT NULL,
            src_ip          TEXT    NOT NULL,
            prevention_type TEXT    DEFAULT '',
            reason          TEXT    DEFAULT '',
            severity        TEXT    DEFAULT 'INFO',
            created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_prev_ip
        ON prevention_events(src_ip)
    """)
    conn.commit()
    conn.close()
    print("✅ Firewall Database Initialized Successfully!")
    print("   Tables: blacklist | security_events | users | login_attempts")

if __name__ == "__main__":
    init_db()
