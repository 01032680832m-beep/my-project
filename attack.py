import threading
import time as _time
import requests

target_url = "http://127.0.0.1:5000/"

def attack(duration=15, stop_event=None):
    """بتبعت requests متكررة لحد ما الوقت يخلص أو الـ stop_event يتفعل"""
    start = _time.time()
    while _time.time() - start < duration:
        if stop_event and stop_event.is_set():
            return
        try:
            response = requests.get(target_url, timeout=2)
            if response.status_code == 429:
                print(f"🚫 BLOCKED! Mostafa Firewall intercepted the attack (Status: 429)")
            else:
                print(f"Request sent! Status: {response.status_code}")
        except Exception:
            print("Server is down or blocked!")

def run_attack(num_threads=500, duration=15):
    """
    بتشغل هجوم تجريبي محلي لمدة `duration` ثانية بس ثم يتوقف تلقائيًا.
    استخدام: python attack.py
    """
    print(f"🚀 بدء اختبار DDoS: {num_threads} thread لمدة {duration} ثانية...")
    stop_event = threading.Event()
    threads = []
    for _ in range(num_threads):
        t = threading.Thread(target=attack, args=(duration, stop_event), daemon=True)
        t.start()
        threads.append(t)
    try:
        for t in threads:
            t.join(timeout=duration + 5)
    except KeyboardInterrupt:
        stop_event.set()
    print("✅ انتهى الاختبار.")

# === تعديل: كان فيه for-loop بيشغّل 500 thread تلقائيًا بمجرد استيراد الملف
# (حتى لو حد عمل import attack من ملف تاني!) وكل thread فيه while True من غير توقف.
# دلوقتي التشغيل بيحصل بس لو شغّلت الملف مباشرة (python attack.py)، ومحدد بمدة زمنية.
# === تعديل: كان فيه for-loop بيشغّل 500 thread تلقائيًا بمجرد استيراد الملف
# (حتى لو حد عمل import attack من ملف تاني!) وكل thread فيه while True من غير توقف.
# دلوقتي التشغيل بيحصل بس لو شغّلت الملف مباشرة (python attack.py)، ومحدد بمدة زمنية.
# (كود التشغيل الفعلي اتنقل لآخر الملف بعد تعريف attack_lite)
# ============================================================
# === إضافة جديدة: attack_lite — نسخة خفيفة للتيست
# الكود الأصلي فوق مش اتغير — ده بس إضافة ===
# ============================================================

def attack_lite(num_threads=50, delay=0.1, duration=20):
    """
    نسخة خفيفة من الهجوم — عدد threads أقل، فيها delay، وبتوقف نفسها
    تلقائيًا بعد `duration` ثانية بدل ما تفضل شغالة للأبد لحد Ctrl+C.
        attack_lite(num_threads=50, delay=0.1, duration=20)
    """
    import threading as _threading

    stop_event = _threading.Event()

    def _single_attack():
        while not stop_event.is_set():
            try:
                r = requests.get(target_url, timeout=2)
                if r.status_code == 429:
                    print(f"🚫 BLOCKED! Mostafa Firewall intercepted (429)")
                else:
                    print(f"Request sent! Status: {r.status_code}")
            except Exception:
                print("Server is down or blocked!")
            stop_event.wait(delay)   # ← delay بين كل request (وبيوقف فورًا لو الـ event اتفعل)

    print(f"🚀 attack_lite started: {num_threads} threads, delay={delay}s, duration={duration}s")
    threads = []
    for _ in range(num_threads):
        t = _threading.Thread(target=_single_attack, daemon=True)
        t.start()
        threads.append(t)
    try:
        stop_event.wait(duration)
    except KeyboardInterrupt:
        pass
    stop_event.set()
    print("\n✅ attack_lite stopped cleanly")

if __name__ == "__main__":
    # شغّل نسخة خفيفة افتراضيًا (آمن على أي جهاز). لو عايز النسخة التقيلة:
    # غيّرها لـ run_attack(num_threads=500, duration=15)
    attack_lite(num_threads=50, delay=0.1, duration=20)
