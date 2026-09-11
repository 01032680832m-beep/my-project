#!/usr/bin/env python3
"""
mostafa.py — Entry Point الرسمي لمشروع Mostafa Firewall

الاستخدام:
    python mostafa.py              # تشغيل عادي
    python mostafa.py --check      # فحص جاهزية النظام بس من غير تشغيل
    python mostafa.py --reset-db   # إعادة تهيئة قاعدة البيانات

FIX #17: الملف ده كان فاضي تمامًا. دلوقتي بقى entry point موحد بدل
          ما الـ main.py يشتغل مباشرة.
"""
import sys
import os


def main():
    # فحص الـ flags
    if "--check" in sys.argv:
        from startup_check import run_readiness_check
        run_readiness_check()
        return

    if "--reset-db" in sys.argv:
        confirm = input("⚠️  هتمسح كل البيانات وتبدأ من أول وجديد. موافق؟ (yes/no): ")
        if confirm.strip().lower() == "yes":
            import os
            for f in ["firewall.db", "firewall.db-shm", "firewall.db-wal",
                      "firewall_report.csv", "firewall_logs.txt"]:
                try:
                    os.remove(f)
                    print(f"🗑️  {f} اتمسح")
                except FileNotFoundError:
                    pass
            from db_setup import init_db
            init_db()
            print("✅ قاعدة البيانات اتعملت من جديد")
        else:
            print("❌ إلغاء")
        return

    # التشغيل العادي
    print("🛡️  Mostafa Firewall — Starting...")
    import runpy
    runpy.run_module("main", run_name="__main__")


if __name__ == "__main__":
    main()
