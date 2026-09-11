# Mostafa Firewall — Known Limitations

هذا الملف بيوثّق الحدود التقنية المعروفة في المشروع بشكل صريح ومباشر.
الهدف: أي حد بيراجع المشروع (دكتور، مقيّم، مطوّر تاني) يعرف بالظبط
النظام بيعمل إيه ومش بيعمل إيه — من غير ادّعاءات غير دقيقة.

---

## 1. HTTPS / TLS Payload Inspection — غير متاحة

### الوضع الحالي
النظام بيستخدم **Scapy** لالتقاط الباكتات على مستوى الشبكة (Layer 3/4)
وبيقرا محتواها الخام (`packet['Raw'].load`) عشان يكشف SQL Injection وXSS
وأنواع تانية من الهجمات.

المشكلة: لو الترافيك مشفّر بـ **TLS/HTTPS** (وده معظم الإنترنت النهاردة)،
محتوى الـ payload اللي بيوصل لـ Scapy بيكون **بيانات مشفّرة عشوائية الشكل**،
مش نص واضح. يعني الـ regex patterns بتاعتنا (SQL keywords، `<script>`،
إلخ) **مستحيل تلاقي أي حاجة** جوه ترافيك HTTPS، مهما كان الهجوم واضح.

### السؤال المتوقع من أي حد بيراجع المشروع
> "هل النظام بيكشف SQL Injection جوه HTTPS؟"

### الإجابة الدقيقة
**لأ.** الكشف على مستوى الـ payload (SQL Injection, XSS, Command
Injection, Path Traversal) بيشتغل بس على ترافيك **غير مشفّر** (HTTP
العادي، أو أي بروتوكول تاني بيبعت نص واضح). أما الكشف على مستوى
الشبكة (Blacklisted IPs، Blocked Ports، Rate Limiting) فبيفضل شغال
عادي بغض النظر عن التشفير، لأنه مش محتاج يقرا محتوى الباكت أصلًا.

### ليه معملناش TLS Interception (MITM)؟
تقنيًا ممكن نعمل decrypt للـ HTTPS traffic عن طريق:
- SSL/TLS interception proxy (زي mitmproxy) بيعمل نفسه Man-in-the-Middle
- تثبيت شهادة CA مخصوصة على كل جهاز عايزين نراقبه

اخترنا **متعملهاش** للأسباب دي:
1. **تعقيد كبير جدًا** يتخطى نطاق مشروع تخرج - محتاج certificate
   management كامل وبنية تحتية إضافية.
2. **مخاطر أمنية حقيقية**: أي MITM proxy بيبقى نقطة فشل واحدة تقدر
   تشوف *كل* الترافيك المشفّر - لو اتخترق هو نفسه، بقى أخطر من عدم
   وجوده أصلًا.
3. **قيود قانونية/أخلاقية**: فك تشفير ترافيك المستخدمين (حتى لو على
   شبكتك بتاعتك) له اعتبارات privacy لازم تتاخد بجدية.

### الحل الاحترافي البديل
النظام بيكمل شغل على مستوى الشبكة (Network Metadata Detection) حتى
مع الترافيك المشفّر:
- Blacklisted IP detection ✅ شغالة على أي ترافيك
- Blocked Port rules ✅ شغالة على أي ترافيك
- Rate limiting / DDoS protection (Flask-Limiter) ✅ شغالة على مستوى
  الـ Application Layer بغض النظر عن HTTPS
- Payload inspection (SQL/XSS/etc) ⚠️ HTTP غير المشفّر بس

هذا نمط معروف ومقبول في صناعة الأمن السيبراني، وبيتسمى عادة
**"TLS-aware limitation"** — النظام واعي بحدوده ومش بيدّعي قدرة مش عنده.

---

## 2. TCP Stream Reassembly — تنفيذ مبسّط (مش RFC-compliant كامل)

النظام بيجمّع الـ payload بتاع نفس الاتصال (نفس IP+port) على نافذة
زمنية قصيرة (5 ثواني) عشان يقفش هجوم اتقسم على أكتر من packet. ده
**مش** إعادة تجميع TCP كاملة بمواصفات RFC 793 (مفيش معالجة لـ:
sequence number ordering, retransmission, out-of-order packets,
fragmented IP). كافي لمعظم الحالات العملية، لكن مش بديل لمكتبة
reassembly متخصصة (زي اللي موجودة في Suricata/Snort الاحترافية).

---

## 3. True Inline IPS — Detect-then-React مش Inline Blocking

Scapy بيستخدم **passive packet capture** — بيسمع الباكتات اللي عدّت
أصلًا، مش بيقدر يمنع باكت معيّن *قبل* ما يوصل. الحظر الفعلي بيحصل عن
طريق إضافة قاعدة في Windows Firewall (`netsh`) بعد اكتشاف الهجوم، وده
بيمنع الباكتات **الجايه بعد كده** من نفس المصدر، مش الباكت اللي
سبّب الاكتشاف نفسه.

يعني النظام هو **Detect → React → Block** (IDS يتحول IPS تلقائي)،
مش **True Inline IPS** حقيقي (اللي بيقدر يرفض الباكت الأول نفسه قبل
ما يوصل للوجهة). الفرق التقني: True Inline IPS محتاج يكون *في مسار*
الترافيك فعليًا (زي WinDivert أو NDIS driver)، مش مجرد مستمع جانبي.

---

## الخلاصة

المشروع بيوفّر:
- ✅ Network-level detection & blocking (IPs, Ports) — بغض النظر عن التشفير
- ✅ Application-layer payload detection (SQL/XSS/etc) — على ترافيك غير مشفّر بس
- ✅ Application-layer DoS protection (Rate limiting) — بغض النظر عن التشفير
- ⚠️ التجميع والحظر مبسّطين مقارنة بأدوات enterprise (Suricata/Snort)،
  وده متوقع ومقبول تمامًا لمشروع تخرج — المهم إن الحدود موثقة وواضحة.
