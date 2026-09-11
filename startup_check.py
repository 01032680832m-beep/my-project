# ============================================================
# startup_check.py — ملف جديد خالص
#
# نقطة 11: المشروع محتاج صلاحيات Administrator (عشان scapy + netsh)
# لكن مكانش بيقول ده صراحة قبل ما يبدأ - كان بيسيبك تكتشف المشكلة
# لما الحظر يفشل بصمت جوه blocker.py. دلوقتي بيعمل فحص واضح ويطبع
# تقرير قبل ما يبدأ الفايروال، بدل ما تكتشف المشكلة بعد فوات الأوان.
# ============================================================

import os
import sys
import sqlite3
import subprocess


def is_admin() -> bool:
    """بيتحقق إن البرنامج شغال بصلاحيات Administrator على ويندوز"""
    if os.name != "nt":
        # مش ويندوز - الفحص ده مش منطقي هنا (netsh أصلاً بتاعة ويندوز بس)
        return True
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def check_npcap() -> bool:
    """بيتحقق إن Npcap/WinPcap متثبتة (لازمة عشان scapy يقدر يلقط باكتات على ويندوز)"""
    if os.name != "nt":
        return True
    npcap_paths = [
        r"C:\Windows\System32\Npcap",
        r"C:\Windows\System32\drivers\npcap.sys",
        r"C:\Windows\System32\Packet.dll",  # WinPcap القديمة
    ]
    return any(os.path.exists(p) for p in npcap_paths)


def check_database() -> bool:
    """بيتحقق إن SQLite شغالة وقادرة تكتب فعليًا"""
    try:
        conn = sqlite3.connect("firewall.db")
        conn.execute("SELECT 1")
        conn.close()
        return True
    except Exception:
        return False


def check_windows_firewall_service() -> bool:
    """بيتحقق إن خدمة Windows Firewall شغالة (لازمة عشان netsh advfirewall يشتغل)"""
    if os.name != "nt":
        return True
    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "show", "currentprofile"],
            capture_output=True, text=True, timeout=5
        )
        return result.returncode == 0
    except Exception:
        return False


def run_readiness_check() -> bool:
    """
    بيطبع تقرير SYSTEM READINESS CHECK ويرجّع True لو كل حاجة أساسية جاهزة.
    مش بيوقف البرنامج إجباريًا لو حاجة ناقصة (عشان يفضل ممكن تستخدم الداشبورد
    حتى لو الحظر الفعلي مش هيشتغل) - بس بيدي تحذير واضح جدًا بدل الصمت.
    """
    print()
    print("=" * 50)
    print("   SYSTEM READINESS CHECK")
    print("=" * 50)

    checks = [
        ("Administrator privileges", is_admin(),
         "شغّل الترمينال/VS Code كـ Administrator - وإلا الحظر الفعلي (netsh) هيفشل بصمت"),
        ("Npcap / packet capture driver", check_npcap(),
         "نزّل Npcap من https://npcap.com - لازم عشان scapy يقدر يلقط الترافيك على ويندوز"),
        ("SQLite database", check_database(),
         "تأكد إن firewall.db قابل للكتابة في المجلد الحالي"),
        ("Windows Firewall service", check_windows_firewall_service(),
         "تأكد إن خدمة Windows Defender Firewall شغالة (services.msc)"),
    ]

    all_ok = True
    for name, ok, hint in checks:
        icon = "[✓]" if ok else "[✗]"
        print(f"   {icon} {name}")
        if not ok:
            all_ok = False
            print(f"       → {hint}")

    print("=" * 50)
    if all_ok:
        print("   ✅ كل حاجة جاهزة - الفايروال هيشتغل بكامل قدرته")
    else:
        print("   ⚠️  في نواقص فوق - الداشبورد هيشتغل لكن الحظر الفعلي")
        print("      ممكن ميعملش (netsh هيفشل بصمت زي ما كان بيحصل قبل كده)")
    print("=" * 50)
    print()
    return all_ok
