# Qolgan ishlar: tugallanmagan va tasdiqlanmagan hamma narsa (TZ 22)

Sana: 2026-12-10. Bu hujjat yakuniy paketning (TZ 22: to‘liq regressiya, QA dalili, hujjatlar) natijasi: katalogdagi 316 kod, TZ 6.1, 20 va 21 bo‘limlari bo‘yicha **nima qilinmagan yoki qisman qilingan, nega, va nima yopadi**. U mahsulotni maqtamaydi va qabul dalili o‘rnini bosmaydi.

Raqamlar va kodlar ro‘yxati qo‘lda yozilmaydi: ular `scripts/remaining_gaps.py` orqali `docs/check-catalog.json` dan hisoblanadi va `<!-- generated:... -->` belgilari orasida turadi. `backend/tests/test_remaining_gaps.py` hujjat bilan skript chiqishini solishtiradi, shuning uchun katalog o‘zgarsa va hujjat yangilanmasa, sinov yiqiladi. Yangilash: `python scripts/remaining_gaps.py --write`.

## 1. Raqamlar

Hisoblangan natija (qo‘lda tahrir qilinmaydi):

<!-- generated:counts -->
Katalog: **316** talab kodi, dastur versiyasi 2.0.0. To‘liq TZ qabul qilingan: **yo‘q** (`fullSpecificationAccepted`). Real qabul dalili bilan tasdiqlangan (`validated`): **0** ta kod.

| Holat | Kodlar soni |
|---|---|
| kod va avtomatik sinov bor (`implemented`) | 93 |
| qisman (`partial`) | 196 |
| qurilmagan (`not_implemented`) | 2 |
| faqat laboratoriya dalili (`lab_evidence_only`) | 12 |
| tasdiqlanmagan (`not_validated`) | 13 |
| **Jami** | **316** |

| Yo‘nalish | Jami | `implemented` | `partial` | `not_implemented` | `lab_evidence_only` | `not_validated` |
|---|---|---|---|---|---|---|
| CAM | 23 | 0 | 23 | 0 | 0 | 0 |
| CON | 12 | 6 | 5 | 1 | 0 | 0 |
| LAN | 9 | 4 | 5 | 0 | 0 | 0 |
| NET | 15 | 0 | 15 | 0 | 0 | 0 |
| AD | 44 | 12 | 32 | 0 | 0 | 0 |
| WIN | 33 | 0 | 33 | 0 | 0 | 0 |
| LNX | 20 | 0 | 20 | 0 | 0 | 0 |
| PRN | 13 | 0 | 13 | 0 | 0 | 0 |
| IOT | 10 | 0 | 10 | 0 | 0 | 0 |
| WEB | 12 | 3 | 9 | 0 | 0 | 0 |
| VUL | 20 | 9 | 11 | 0 | 0 | 0 |
| RISK | 18 | 17 | 1 | 0 | 0 | 0 |
| SET | 22 | 16 | 6 | 0 | 0 | 0 |
| REP | 20 | 16 | 4 | 0 | 0 | 0 |
| SEC | 20 | 10 | 9 | 1 | 0 | 0 |
| QA | 25 | 0 | 0 | 0 | 12 | 13 |
<!-- /generated:counts -->

Qanday o‘qiladi:

- `implemented` faqat shuni bildiradi: TZ bandining **butun** ma’nosi kod va avtomatik sinovlar (ijobiy, salbiy va noma’lum/yaroqsiz kirish) bilan qoplangan. Bu sinovlar nazoratli localhost xizmatlari va soxta javoblar bilan o‘tadi. Bu **qabul emas**.
- `validated` — haqiqiy qabul dalili. U **hech bir kodda** yo‘q (yuqoridagi jadval). Katalogga band qo‘shish yoki `implemented` qilish uni o‘zgartirmaydi.
- `partial` — bir qismi kod va sinov bilan bor, qolgani yozilgan. `not_implemented` — qurilmagan, sababi bilan.
- `lab_evidence_only` va `not_validated` faqat QA-01…25 uchun. `lab_evidence_only`: laboratoriyada sinab bo‘ladigan xulq nazoratli localhost sinovlari bilan qoplangan va sinovlar nomi bilan `acceptanceNote` da keltirilgan. `not_validated`: qabul o‘lchovi yoki tashqi dalil yo‘q; ayrim bunday bandda (masalan QA-14, 15, 16) laboratoriya sinovi bor, lekin holat o‘zgartirilmagan, chunki holatni almashtirish qabul qarori, sinov yozish emas. Hech bir QA bandi `implemented` emas.
- Katalogdagi har bir QA bandining `acceptanceNote` qismi aynan shu ikkisini ajratadi: «Laboratoriya dalili» (qaysi sinovlar) va «Haqiqiy qabul uchun hali kerak».

## 2. Tashqi resurs yopadigan guruhlar

Har guruhda: nega yopilmagan, nima yopadi va tegishli kodlar (tugallanmagan kodlar katalogdan olingan). Bir kod faqat bitta guruhda turadi; ko‘p kod bir nechta yopuvchiga muhtoj bo‘lsa, asosiysi tanlangan va qolganlari matnda aytilgan.

### 2.1. Windows laboratoriyasi: real WinRM/CIM (`windows`)

- **Sabab.** WinRM/CIM yo‘li va barcha `WIN-*` nazoratlari faqat soxta PowerShell javoblari va Python test almashtirgichlari bilan sinalgan. Yangi skriptlar real Windowsda ishga tushirilmagan. Imzolangan Microsoft hayotiy sikl/yangilanish ma’lumoti yo‘q (faqat sinov yozuvlari). Hisobning haqiqiy vakolati (guruh va token) o‘qilmaydi: daraja faqat bajarilgan o‘qishlardan xulosa qilinadi (CON-07). Lokal parol siyosati, NTFS ruxsatlari, ichma-ich guruhlar, `gpresult`, `auditpol`, LAPS, zaxira vositalari jonli o‘qilmaydi.
- **Nima yopadi.** Ro‘yxatga olingan Windows Server va mijoz versiyalari (domenli va domensiz), WinRM HTTPS, har xil vakolatli hisoblar; har nazorat uchun qo‘lda tekshirilgan to‘g‘ri javob; Security Center `productState` kodlarini real mahsulotlarda tasdiqlash; imzolangan emitent ma’lumoti; natijalarni pilot bilan kelishilgan mezonlarga solishtirish.
- **Qamrovga kirmaydi.** SCADA/ASUTP.

<!-- generated:group:windows -->
Tugallanmagan kodlar: **38**.

| Kod | Holat | Sarlavha |
|---|---|---|
| CON-02 | `partial` | Domenli va domensiz muhitlarni qo‘llab-quvvatlash. |
| CON-03 | `partial` | WinRM orqali ruxsatli masofaviy Windows auditi. |
| CON-04 | `partial` | WMI/CIM orqali ruxsatli tizim ma’lumotlarini olish. |
| CON-06 | `partial` | Domen va lokal hisoblarni qo‘llab-quvvatlash. |
| CON-07 | `partial` | Hisobning haqiqiy vakolatlarini baholash. |
| WIN-01 | `partial` | OS nomi, versiyasi, Build. |
| WIN-18 | `partial` | BitLocker holati (kalitlarni yig‘masdan). |
| WIN-02 | `partial` | OS qo‘llab-quvvatlash holati. |
| WIN-19 | `partial` | USB foydalanish siyosati. |
| WIN-03 | `partial` | Yetishmayotgan xavfsizlik yangilanishlari. |
| WIN-20 | `partial` | Amalda qo‘llanilgan GPO. |
| WIN-04 | `partial` | O‘rnatilgan dasturlar va versiyalar. |
| WIN-21 | `partial` | Xavfsizlik hodisalari jurnali. |
| WIN-05 | `partial` | Dasturlardagi CVE. |
| WIN-22 | `partial` | UAC sozlamalari. |
| WIN-06 | `partial` | Antivirus mavjudligi. |
| WIN-23 | `partial` | Keraksiz va xavfli xizmatlar. |
| WIN-07 | `partial` | Antivirus ishlash holati. |
| WIN-24 | `partial` | Avtomatik ishga tushuvchi dasturlar. |
| WIN-08 | `partial` | Antivirus bazasi yangilanish holati. |
| WIN-25 | `partial` | Rejalashtirilgan vazifalar konfiguratsiyasi. |
| WIN-09 | `partial` | EDR mavjudligi va kuzatiladigan holati. |
| WIN-26 | `partial` | Secure Boot holati. |
| WIN-10 | `partial` | Windows Firewall holati. |
| WIN-27 | `partial` | TPM mavjudligi va holati. |
| WIN-11 | `partial` | Lokal administratorlar. |
| WIN-28 | `partial` | Credential Guard holati. |
| WIN-12 | `partial` | Faol bo‘lmagan lokal hisoblar. |
| WIN-29 | `partial` | Windows LAPS holati. |
| WIN-13 | `partial` | Lokal parol siyosati. |
| WIN-30 | `partial` | Zaxira nusxalash holati. |
| WIN-14 | `partial` | Umumiy papkalar. |
| WIN-31 | `partial` | Vaqt sinxronizatsiyasi. |
| WIN-15 | `partial` | Ortiqcha papka ruxsatlari. |
| WIN-32 | `partial` | Ekran avtomatik bloklash siyosati. |
| WIN-16 | `partial` | SMB xavfsizlik sozlamalari. |
| WIN-33 | `partial` | Eskirgan va xavfli tarmoq protokollari. |
| WIN-17 | `partial` | RDP xavfsizlik konfiguratsiyasi. |
<!-- /generated:group:windows -->

### 2.2. Active Directory laboratoriyasi (`ad`)

- **Sabab.** LDAPS o‘tishi faqat soxta LDAP javoblari bilan sinalgan. Real forest, trust, PSO, ADCS, GPO, LAPS, krbtgt, DNS va delegatsiya holatlarida qabul yo‘q. Hisobga tatbiq etilgan maxsus siyosat, GPO, LDAP imzolash talabi va sayt/subnet/DNS ma’lumoti to‘liq o‘qilmaydi (AD-001); imzolangan Microsoft hayotiy sikl yozuvi yo‘q (AD-005); forest trustda SID filtrlash kiruvchi trustda aniq o‘qilmaydi (AD-006); faollik chegaralari `lastLogonTimestamp` kechikishi (14 kungacha) bilan cheklanadi; katalog o‘tishi muddati so‘rovning `collectorTimeoutMs` qiymatiga teng, kesilgan natija «o‘tdi» bo‘lmaydi. Yamoq isboti yo‘q: CVE nomzodi bo‘lib qoladi. Domain Admin ixtiyoriy va faqat ADga tegishli: usiz baholanmaydigan bandlar «tekshirilmadi» qoladi, «o‘tdi» emas.
- **Nima yopadi.** Ruxsatli AD laboratoriyasi (bir va ko‘p domenli forest, kamida bitta DC, tekshirilgan LDAPS), oddiy hisob va ixtiyoriy Domain Admin; ma’lum noto‘g‘ri sozlamalar kiritilgan to‘g‘ri javob ro‘yxati; tashkilotning tasdiqlangan ro‘yxatlari (`adPolicy`).

<!-- generated:group:ad -->
Tugallanmagan kodlar: **32**.

| Kod | Holat | Sarlavha |
|---|---|---|
| AD-001 | `partial` | Domen nomi va infratuzilmasi. |
| AD-005 | `partial` | Kontroller operatsion tizimi va versiyasi. |
| AD-006 | `partial` | Domenlararo ishonch munosabatlari. |
| AD-007 | `partial` | Replikatsiya holati. |
| AD-008 | `partial` | DNS konfiguratsiyasi. |
| AD-009 | `partial` | Vaqt sinxronizatsiyasi. |
| AD-010 | `partial` | Kontrollerlarning xavfsizlik yangilanishlari. |
| AD-020 | `partial` | Siyosatga zid hisob sozlamalari. |
| AD-021 | `partial` | Ortiqcha vakolatli xizmat hisoblari. |
| AD-022 | `partial` | Takrorlangan yoki eskirgan hisoblar. |
| AD-023 | `partial` | Delegatsiya qilingan huquqlar. |
| AD-024 | `partial` | Tasdiqlangan vakolatlar ro‘yxatiga nomuvofiqlik. |
| AD-025 | `partial` | Parol minimal uzunligi. |
| AD-026 | `partial` | Parol murakkabligi talablari. |
| AD-027 | `partial` | Parollar tarixi. |
| AD-028 | `partial` | Parolning amal qilish siyosati. |
| AD-029 | `partial` | Hisobni bloklash chegarasi. |
| AD-030 | `partial` | Hisobni bloklash muddati. |
| AD-031 | `partial` | Maxsus (Fine-Grained) parol siyosatlari va amaldagi tatbiqi. |
| AD-032 | `partial` | Parolni qaytariladigan shaklda saqlash sozlamasi. |
| AD-033 | `partial` | ZeroLogon bo‘yicha yangilanish va himoya konfiguratsiyasi. |
| AD-034 | `partial` | PrintNightmare bo‘yicha yangilanish va Print Spooler siyosati. |
| AD-035 | `partial` | Kerberos autentifikatsiyasi va shifrlash konfiguratsiyasi. |
| AD-036 | `partial` | NTLM autentifikatsiya siyosati. |
| AD-037 | `partial` | LDAP imzolash va himoyalangan ulanish. |
| AD-038 | `partial` | SMBv1 va SMB imzolash siyosati. |
| AD-039 | `partial` | AD CS shablonlar va ruxsatlar tahlili. |
| AD-040 | `partial` | Windows LAPS konfiguratsiyasi (sirlarni yig‘masdan). |
| AD-041 | `partial` | Credential Guard holati. |
| AD-042 | `partial` | GPO xavfsizlik siyosatlari va tatbiq etilish doirasi. |
| AD-043 | `partial` | GPO orqali Firewall, USB, antivirus, audit jurnali va ekran bloklash talablari. |
| AD-044 | `partial` | Domen kontrolleri ichki konfiguratsiyasi va ruxsatli xavfsizlik jurnallari. |
<!-- /generated:group:ad -->

### 2.3. Linux/SSH laboratoriyasi (`linux`)

- **Sabab.** SSH o‘qishlari (doimiy, faqat o‘qiydigan buyruq jadvali) soxta SSH serveri bilan sinalgan. Haqiqiy Ubuntu, Debian va RHEL oilasi serverlarida (ruxsati cheklangan hisob va root bilan) qabul yo‘q; emitent tekshirgan tuzatma va hayotiy sikl ma’lumoti yo‘q (LNX-01, 03, 05); SSH `Match` shartlari foydalanuvchi/manzil bo‘yicha baholanmaydi; LDAP/SSSD sudo qoidalari, `.socket` orqali ishga tushadigan xizmatlar, systemd bo‘lmagan tizimlar, Podman va Kubernetes, zaxirani jonli o‘qish o‘qilmaydi.
- **Nima yopadi.** Ma’lum sozlamali Linux hostlar matritsasi (Ubuntu, Debian, RHEL oilasi; cheklangan hisob va root), kutilgan natijalar bilan solishtirish, imzolangan emitent ma’lumoti.

<!-- generated:group:linux -->
Tugallanmagan kodlar: **20**.

| Kod | Holat | Sarlavha |
|---|---|---|
| LNX-01 | `partial` | Linux distributivi va versiyasi. |
| LNX-02 | `partial` | Kernel versiyasi. |
| LNX-03 | `partial` | Xavfsizlik yangilanishlari. |
| LNX-04 | `partial` | O‘rnatilgan paketlar. |
| LNX-05 | `partial` | Paketlardagi CVE. |
| LNX-06 | `partial` | Foydalanuvchilar va guruhlar. |
| LNX-07 | `partial` | Root va sudo huquqlari. |
| LNX-08 | `partial` | SSH xavfsizlik konfiguratsiyasi. |
| LNX-09 | `partial` | Firewall holati. |
| LNX-10 | `partial` | Ishlayotgan xizmatlar. |
| LNX-11 | `partial` | Avtomatik ishga tushuvchi xizmatlar. |
| LNX-12 | `partial` | Muhim tizim fayllarining ruxsatlari. |
| LNX-13 | `partial` | Parol siyosati. |
| LNX-14 | `partial` | Xavfsizlik jurnallari. |
| LNX-15 | `partial` | SELinux/AppArmor holati. |
| LNX-16 | `partial` | Disk shifrlash holati. |
| LNX-17 | `partial` | Rejalashtirilgan vazifalar. |
| LNX-18 | `partial` | Zaxira nusxalash holati. |
| LNX-19 | `partial` | Vaqt sinxronizatsiyasi. |
| LNX-20 | `partial` | Docker va konteynerlar xavfsizlik konfiguratsiyasi. |
<!-- /generated:group:linux -->

### 2.4. Tarmoq uskunalari: kommutator, router, firewall (`network`)

- **Sabab.** SNMPv3, LLDP/CDP, VLAN va RESTCONF ACL o‘qishlari soxta javoblar bilan sinalgan. NTP, jurnal, zaxira va kirish holati uchun standart MIB yo‘q: ular faqat oflayn konfiguratsiya dalilidan baholanadi. UDP xizmatlari, VLAN a’zoligi va ACL amaldagi ta’siri, import ACL/VLAN dalilini segmentatsiya siyosatiga bog‘lash va haqiqiy emitent hayotiy sikl ma’lumoti yo‘q. Faqat standart SNMP/LLDP/RESTCONF o‘qiladi; vendorga xos yo‘llar uchun namuna va qaror kerak.
- **Nima yopadi.** Real kommutator, router va firewall (yoki vendor namunalari) bilan o‘qish dalili, haqiqiy emitent hayotiy sikl ma’lumoti, jismoniy xarita bilan solishtirish; sezgir qurilmaga yozish yo‘qligini kuzatuv bilan tasdiqlash (QA-25).

<!-- generated:group:network -->
Tugallanmagan kodlar: **15**.

| Kod | Holat | Sarlavha |
|---|---|---|
| NET-01 | `partial` | Ruxsatsiz yoki noma’lum qurilmalar — tasdiqlangan inventar bilan solishtirish. |
| NET-02 | `partial` | Eskirgan firmware. |
| NET-03 | `partial` | Eskirgan yoki xavfli boshqaruv protokollari. |
| NET-04 | `partial` | SNMP xavfsizlik konfiguratsiyasi. |
| NET-05 | `partial` | Himoyalanmagan boshqaruv interfeyslari. |
| NET-06 | `partial` | SSL/TLS konfiguratsiyalari. |
| NET-07 | `partial` | Ortiqcha ochiq xizmatlar. |
| NET-08 | `partial` | VLAN konfiguratsiyalari. |
| NET-09 | `partial` | Segmentatsiya siyosatiga zid ulanishlar. |
| NET-10 | `partial` | Vaqt sinxronizatsiyasi. |
| NET-11 | `partial` | Xavfsizlik jurnallari holati. |
| NET-12 | `partial` | Konfiguratsiyalar zaxiralash holati. |
| NET-13 | `partial` | Boshqaruv tarmog‘i ajratilganligi. |
| NET-14 | `partial` | Qo‘llab-quvvatlash muddati tugagan qurilmalar. |
| NET-15 | `partial` | Qurilmaga kirish va vakolat siyosati. |
<!-- /generated:group:network -->

### 2.5. Printer va IT IoT qurilmalari (`printer-iot`)

- **Sabab.** Faqat SNMPv3 standart MIB (HOST-RESOURCES, Printer-MIB, ENTITY-MIB, UPS-MIB, IP/IF-MIB) soxta javoblar bilan sinalgan. Hujjat saqlash muddati va shifrlash, autentifikatsiya sozlamalari va tashqi (bulut/P2P) xizmatlar standart MIBda ko‘rinmaydi va faqat oflayn dalildan baholanadi; IPPS (631) va boshqa TLS xizmatlar sertifikati, UDP xizmatlari, SNMPv1/v2c va SMBv1 jonli tekshirilmaydi (community taxmin qilinmaydi); boshqa IT IoT turlari uchun standart MIB yo‘q.
- **Nima yopadi.** Real printer va UPS/IoT modellarida moslik, vendor API yoki namunalari, haqiqiy firmware CVE ma’lumoti va laboratoriya qabuli.

<!-- generated:group:printer-iot -->
Tugallanmagan kodlar: **23**.

| Kod | Holat | Sarlavha |
|---|---|---|
| PRN-01 | `partial` | Model va ishlab chiqaruvchi. |
| IOT-01 | `partial` | Qurilma turi/modeli. |
| PRN-02 | `partial` | IP va MAC. |
| IOT-02 | `partial` | Firmware va dastur versiyasi. |
| PRN-03 | `partial` | Firmware versiyasi. |
| IOT-03 | `partial` | Ma’lum zaifliklar. |
| PRN-04 | `partial` | CVE. |
| IOT-04 | `partial` | Ochiq xizmatlar. |
| PRN-05 | `partial` | Eskirgan protokollar. |
| IOT-05 | `partial` | Boshqaruv interfeysi xavfsizligi. |
| PRN-06 | `partial` | Ochiq boshqaruv interfeysi. |
| IOT-06 | `partial` | Eskirgan protokollar. |
| PRN-07 | `partial` | SNMP xavfsizligi. |
| IOT-07 | `partial` | Autentifikatsiya konfiguratsiyasi. |
| PRN-08 | `partial` | Autentifikatsiya konfiguratsiyasi. |
| IOT-08 | `partial` | Segmentatsiya. |
| PRN-09 | `partial` | Segmentatsiya talablariga moslik. |
| IOT-09 | `partial` | Tasdiqlangan qurilma ekanligi. |
| PRN-10 | `partial` | Ortiqcha xizmatlar. |
| IOT-10 | `partial` | Tashqi xizmatlar konfiguratsiyasi. |
| PRN-11 | `partial` | SSL/TLS sertifikati. |
| PRN-12 | `partial` | Hujjat saqlash xavfsizlik siyosati. |
| PRN-13 | `partial` | Qurilma holati. |
<!-- /generated:group:printer-iot -->

### 2.6. Kamera va NVR (`camera`)

- **Sabab.** ONVIF HTTPS o‘qishlari (faqat ruxsat etilgan o‘qiydigan operatsiyalar) soxta ONVIF serveri bilan sinalgan. ONVIF ko‘rsatmaydigan jonli holatlar (disk sog‘lig‘i, jurnal, zaxira, bulut/P2P, zavod paroli) faqat oflayn dalildan baholanadi, parol sinalmaydi; Hikvision/Dahua vendor API, SNMPv3 va konfiguratsiya eksporti yo‘q; NVR kartasi uchun band/aloqasiz/noma’lum kanallar va ichki PoE/analog kameralar, RTSPS va boshqa TLS portlar sertifikati tasdiqlanmagan; ONVIF moslik matritsasi real modellarsiz yo‘q.
- **Nima yopadi.** Kelishilgan kamera/NVR modellari va firmware ro‘yxati, har modelda o‘qish dalili, haqiqiy emitent hayotiy sikl va firmware CVE ma’lumoti, real qurilma va laboratoriya qabuli.

<!-- generated:group:camera -->
Tugallanmagan kodlar: **23**.

| Kod | Holat | Sarlavha |
|---|---|---|
| CAM-03 | `partial` | Ishlab chiqaruvchi va model. |
| CAM-01 | `partial` | IP kameralarni aniqlash. |
| CAM-02 | `partial` | NVR va DVR qurilmalarini aniqlash. |
| CAM-04 | `partial` | Firmware versiyasi. |
| CAM-05 | `partial` | Ma’lum CVE. |
| CAM-06 | `partial` | Eskirgan boshqaruv protokollari. |
| CAM-07 | `partial` | Himoyalanmagan video uzatish konfiguratsiyasi. |
| CAM-08 | `partial` | Kamera va NVR bog‘lanishi. |
| CAM-09 | `partial` | NVR kanallari holati. |
| CAM-10 | `partial` | Ishlamayotgan yoki aloqasi uzilgan kameralar. |
| CAM-11 | `partial` | Boshqaruv interfeysi xavfsizligi. |
| CAM-12 | `partial` | Segmentatsiya siyosatiga muvofiqlik. |
| CAM-13 | `partial` | Standart hisoblar konfiguratsiyasi (parol sinashsiz). |
| CAM-14 | `partial` | SSL/TLS sertifikatlari. |
| CAM-15 | `partial` | Vaqt sinxronizatsiyasi. |
| CAM-16 | `partial` | Xavfsizlik jurnallari. |
| CAM-17 | `partial` | Tashqi bulut/P2P xizmatlari konfiguratsiyasi. |
| CAM-18 | `partial` | NVR disklarining holati. |
| CAM-19 | `partial` | Video yozuv holati. |
| CAM-20 | `partial` | Yozuvlarni saqlash muddati. |
| CAM-21 | `partial` | Qo‘llab-quvvatlash muddati tugagan qurilmalar. |
| CAM-22 | `partial` | Ortiqcha foydalanuvchi huquqlari. |
| CAM-23 | `partial` | Konfiguratsiya zaxiralash holati. |
<!-- /generated:group:camera -->

### 2.7. Ichki veb-xizmatlar (`web`)

- **Sabab.** Veb nazoratlari nazoratli localhost veb-serverlari bilan sinalgan. Ishonchsiz (o‘z-o‘zidan imzolangan) HTTPS xizmatda sarlavha va cookie o‘qilmaydi; aniq port ro‘yxatidan tashqarida aniqlash, GET/forma/kirishdan keyingi tekshiruv va boshqa tarmoqlardan ochiqlik tekshirilmaydi. Ishlab chiqaruvchi qo‘llab-quvvatlash muddatlari bazasi yo‘q.
- **Nima yopadi.** Real ichki veb-interfeyslar (printer, kamera, kommutator, ichki portal), tekshiruv doirasi haqida qaror (GET/forma/autentifikatsiyali), imzolangan qo‘llab-quvvatlash muddati ma’lumoti.

<!-- generated:group:web -->
Tugallanmagan kodlar: **9**.

| Kod | Holat | Sarlavha |
|---|---|---|
| WEB-01 | `partial` | Veb-xizmatni aniqlash. |
| WEB-07 | `partial` | Boshqaruv interfeysi ochiqligi. |
| WEB-02 | `partial` | Veb-server turi/versiyasi. |
| WEB-08 | `partial` | CVE tahlili. |
| WEB-09 | `partial` | Xavfsizlik konfiguratsiyasi. |
| WEB-10 | `partial` | Kirish siyosatiga muvofiqlik. |
| WEB-05 | `partial` | HTTP xavfsizlik sarlavhalari. |
| WEB-11 | `partial` | Qo‘llab-quvvatlash holati. |
| WEB-12 | `partial` | Cookie xavfsizlik atributlari. |
<!-- /generated:group:web -->

### 2.8. Discovery va inventar real tarmoqda (`inventory`)

- **Sabab.** Discovery TCP bilan cheklangan; OUI ishlab chiqaruvchi jadvali ichiga kiritilmagan (internetdan olish taqiqlangan), keng UDP aniqlash, Windows marshrut jadvali va DNS server tekshiruvi, firewall/switch/NVR vendor eksport formatlari (namunasiz tasdiqlanmaydi), SNMP bo‘lmagan qurilma interfeyslari va ko‘p dalilli aktiv identifikatori (AD GUID, seriya raqami) yo‘q. Qurilmalarning 95% topilishi (QA-06) va tasniflash sifati (QA-07) o‘lchanmagan.
- **Nima yopadi.** Ma’lum to‘g‘ri javobli laboratoriya inventari; aktivni aniqlash siyosati haqida qaror (qaysi dalil birlamchi); vendor eksport namunalari; imzolangan oflayn OUI ma’lumoti haqida qaror.

<!-- generated:group:inventory -->
Tugallanmagan kodlar: **5**.

| Kod | Holat | Sarlavha |
|---|---|---|
| LAN-01 | `partial` | Preflight: adapter, marshrut, DNS, qamrov va ruxsatni tekshirish. |
| LAN-03 | `partial` | Jonli discovery; IP, hostname, MAC (mavjud bo‘lsa), ishlab chiqaruvchi, holat. |
| LAN-04 | `partial` | TCP/UDP xizmatlari, portlar, OS/firmware; HTTP/HTTPS manzili bosiladigan havola. |
| LAN-06 | `partial` | Inventar kartasi: interfeyslar, segment, model, versiya, xizmat, sertifikat, mas’ul, joy, muhimlik, tarix va dalillar. |
| LAN-08 | `partial` | Tashqi dalillarni import qilish: Nmap XML, Excel/CSV, AD, DHCP, firewall/switch, NVR eksporti va JSON. |
<!-- /generated:group:inventory -->

### 2.9. Zaiflik bilimlari va xavf kalibrlash (`knowledge`)

- **Sabab.** Imzolangan oflayn baza, KEV/EPSS/NVD/DSA/USN/OVAL yig‘uvchilari va Nuclei adapteri faqat formati bo‘yicha yozilgan sun’iy fayllar va soxta Nuclei bilan sinalgan: haqiqiy manba fayllari va haqiqiy Nuclei bilan sinov yo‘q, manbalarning tarqatish shartlari tasdiqlanmagan; toza VMda paket yetkazish va katta bazada yuklama sinovi yo‘q. Qayta tekshirish hamma topilma turi uchun emas (qo‘llab-quvvatlanmagani «dalil yetarli emas» bo‘ladi, topilma ochiq qoladi). CVE versiya mosligi nomzod bo‘lib qoladi. Noto‘g‘ri ijobiy/salbiy ulushi o‘lchanmagan. RISK-05: tarmoqqa ochiqlik faqat operator belgisidan olinadi, dalildan avtomatik aniqlanmaydi; xavf modeli pilotda kalibrlanmagan.
- **Nima yopadi.** Haqiqiy manba fayllari bilan yig‘ish sinovi va tarqatish shartlarini tasdiqlash; izolyatsiyalangan laboratoriyada haqiqiy Nuclei va ko‘rib chiqilgan shablonlar; ma’lum zaifliklari bor laboratoriya hostlari; pilot bilan kelishilgan xavf chegaralari; tashkilotning ochiqlik va muhimlik ma’lumoti.

<!-- generated:group:knowledge -->
Tugallanmagan kodlar: **11**.

| Kod | Holat | Sarlavha |
|---|---|---|
| VUL-01 | `partial` | Lokal CVE bazasi. |
| VUL-02 | `partial` | CPE va mahsulot/versiya moslashtirish. |
| VUL-03 | `partial` | Vendor xavfsizlik ma’lumotlari va backport tuzatishlari. |
| VUL-07 | `partial` | Nuclei integratsiyasi. |
| VUL-08 | `partial` | Ko‘rib chiqilgan shablon katalogi. |
| VUL-12 | `partial` | Soxta topilmalarni kamaytirish. |
| VUL-13 | `partial` | Takroriy topilmalarni birlashtirish. |
| VUL-17 | `partial` | Alohida topilmani qayta tekshirish. |
| VUL-18 | `partial` | Zaifliklar tarixi. |
| VUL-20 | `partial` | Ichki veb-xizmatlar auditi. |
| RISK-05 | `partial` | Tarmoq ochiqligi/segmentatsiya. |
<!-- /generated:group:knowledge -->

### 2.10. Ona tilida ko‘rik: rus tili (`russian`)

- **Sabab.** Rus katalogi mexanik to‘liqligi bilan sinalgan (qat’iy rejimda yetishmagan matn xato beradi; ro‘yxatdagi matnlar xom protokol matni yoki texnik namuna). Matnlar ona tilida so‘zlashuvchi tomonidan ko‘rilmagan; dalil gaplarining bir qismi (fixtura sabablari va imzolangan paketning o‘z matni) o‘zbekcha qoladi, ularning soni testlarda cheklangan va faqat kamayishi mumkin. Batafsil: [I18N.md](I18N.md).
- **Nima yopadi.** Ona tilida so‘zlashuvchi mutaxassisning butun interfeys va hisobotlar bo‘yicha ko‘rigi.

<!-- generated:group:russian -->
Tugallanmagan kodlar: **2**.

| Kod | Holat | Sarlavha |
|---|---|---|
| VUL-15 | `partial` | Uz/ru tavsiyalar. |
| REP-10 | `partial` | O‘zbek/rus tillari. |
<!-- /generated:group:russian -->

### 2.11. Mahsulot qarori va pilot (`product`)

- **Sabab.** Bu bandlarda kodning bir qismi bor, qolgani dizayn qarori yoki pilot talabiga bog‘liq: vizual siyosat va hisobot konstruktorining to‘liq UXsi (hozir bo‘limli muharrirlar, versiyalar jadvali va JSON hujjat) hamda har bir siyosat parametrini barcha kollektorlarga ulash (SET-09); manba manzilni WinRM/CIM, Nuclei va IPv6 ulanishlarga qo‘llash (SET-03); SNMP, ONVIF va RESTCONF hisoblari uchun ulanish sinovi (SET-08); ruscha matn ona tilida so‘zlashuvchi ko‘rigidan o‘tmagan (SET-01, SET-17; QA-18); saqlash muddati: jurnal yozuvlari zanjir yaxlitligi uchun o‘chirilmaydi, faqat arxiv fayliga eksport qilinadi, real hajmda tozalash o‘lchanmagan (SET-19); rekvizit va logotip rasm sifatida faqat PDF, DOCX, HTML, SVG va PNG da, XLSX/CSV/JSONda faqat SHA-256 (REP-12); topologiya xaritasi qurilmalar orasidagi ulanishlarni haqiqiy qo‘shni dalilidan to‘liq chizmaydi (REP-09); sertifikatlangan elektron imzo (E-IMZO), imzo sertifikati va erkin matndagi nomlarni to‘liq niqoblash (REP-17).
- **Nima yopadi.** Mahsulot egasining qarorlari, kelishilgan hisobot formatlari va namunalar, rasmiy normativ ekspert mapping (hujjat va bandlarni tashkilot kiritadi), real muhitda (real Windows, katta audit, bir necha operator) hisobotlarni qabul qilish.

<!-- generated:group:product -->
Tugallanmagan kodlar: **9**.

| Kod | Holat | Sarlavha |
|---|---|---|
| SET-01 | `partial` | Umumiy: til, mavzu, bildirishnomalar. |
| SET-03 | `partial` | Tarmoq interfeyslari. |
| SET-08 | `partial` | Hisob vakolatlarini va ulanishni tekshirish. |
| SET-09 | `partial` | Xavfsizlik siyosati konstruktori: parametrlar va versiyalar. |
| SET-17 | `partial` | Hisobot shabloni, til, logotip, eksport. |
| SET-19 | `partial` | Saqlash muddati va arxivlash/o‘chirish. |
| REP-09 | `partial` | Topologiya SVG/PNG eksporti. |
| REP-12 | `partial` | Tashkilot rekvizitlari va logotipi. |
| REP-17 | `partial` | Maxfiylik, niqoblash, SHA-256 yaxlitlik; ixtiyoriy elektron imzo. |
<!-- /generated:group:product -->

### 2.12. Chiqarish, imzolash va toza VM (`release`)

- **Sabab.** Imzolash va tekshirish skriptlari bor, lekin Windowsda sertifikat bilan hech qachon ishga tushirilmagan; kod imzolash sertifikati yo‘q (SEC-12). Dastur yangilash va qaytarish (SEC-13, 14) joyida yangilanadigan manba tuzilmasi uchun ishlaydi, kompilyatsiya qilingan/installer tuzilmasi uchun emas, Windowsda qo‘llash va qaytarish oxirigacha sinalmagan; haqiqiy imzolash kaliti va paketlarni topshirish jarayoni yo‘q; ko‘chirish (SEC-04) sxemasi hozir faqat 0 → 1 qadamga ega. SQLite fayli butunlay shifrlanmagan (sxema, yozuv identifikatori, to‘plam nomi va vaqt ochiq); Linuxdagi kalit faqat dasturlash uchun fayl, DPAPI faqat Windowsda sinaladi (SEC-05). Chiquvchi himoya Python soketlarini qamraydi; PowerShell va Nuclei kabi chet jarayonlar uning tashqarisida (SEC-16). SBOM qulflangan fayllardan; wheel ichidagi JS, host/.NET/WebView2 sanalmagan, ikki yetkazilgan komponentning litsenziyasi aniqlanmagan, zaiflik bazasi mahsulot bilan yetkazilmaydi va administrator oflayn OSV fayllarini o‘zi olib keladi (SEC-17, 18); uchinchi tomon ta’minot zanjiri va huquqiy qabul ochiq.
- **Nima yopadi.** Toza Windows 11 x64 VM matritsasi (Internet uzilgan holda o‘rnatish, ishga tushirish, yangilash, qaytarish, o‘chirish), imzolash sertifikati va imzolangan installer, haqiqiy imzolash kaliti va paket topshirish jarayoni, to‘liq DB shifrlash haqida qaror, kutubxona litsenziyalarining yuridik ko‘rigi.

<!-- generated:group:release -->
Tugallanmagan kodlar: **8**.

| Kod | Holat | Sarlavha |
|---|---|---|
| SEC-04 | `partial` | Yangilash va nazoratli ko‘chirish. |
| SEC-05 | `partial` | Lokal audit bazasi va zaxiralarning shifrlanishi. |
| SEC-12 | `partial` | Raqamli imzolangan installer va bajariladigan fayllar. |
| SEC-13 | `partial` | Imzolangan Software va Knowledge Update paketlari. |
| SEC-14 | `partial` | Xatolikda oldingi ishonchli versiyaga qaytish. |
| SEC-16 | `partial` | Telemetriyasiz, default-deny tashqi ulanish. |
| SEC-17 | `partial` | Uchinchi tomon kutubxona/litsenziya va zaiflik nazorati. |
| SEC-18 | `partial` | SBOM va komponent versiyalari. |
<!-- /generated:group:release -->

### 2.13. Mustaqil ko‘rik (`review`)

- **Sabab.** SEC-19 (mustaqil xavfsizlik ko‘rigi) kod emas, tashqi shaxs ishi: ko‘rik o‘tkazilmagan, faqat tayyorlov hujjati bor ([SECURITY_REVIEW.md](SECURITY_REVIEW.md)); u `not_implemented` qoladi. SEC-20 (sirlar log, eksport, hisobot va diagnostikada oshkor bo‘lmasligi): qoidalar shakl va maydon nomiga tayanadi, tasvirlanmagan shakldagi sir topilmaydi; saqlangan snapshot saqlashda bir marta yumshoq rejimda tozalanadi, shu sababli almashtirilgan dalil yozuvi o‘z SHA-256 qiymatiga mos kelmaydi va yaxlitlik tekshiruvlarida «o‘zgargan» sanaladi (hujjatlangan ma’lum cheklov; to‘liq qabul mustaqil ko‘rikda).
- **Nima yopadi.** Mustaqil ko‘rib chiquvchi (ism, sana, xulosa), jiddiy kamchiliklarning tuzatilishi va qayta ko‘rik; QA-22.

<!-- generated:group:review -->
Tugallanmagan kodlar: **2**.

| Kod | Holat | Sarlavha |
|---|---|---|
| SEC-19 | `not_implemented` | Mustaqil xavfsizlik ko‘rigi. |
| SEC-20 | `partial` | Maxfiy ma’lumotlar log, eksport, hisobot va diagnostikada oshkor bo‘lmasligi. |
<!-- /generated:group:review -->

### 2.14. TZ o‘zi keyingi versiyaga qoldirgan (`deferred`)

- **Sabab.** CON-12 (ixtiyoriy Local Collector, mahalliy imzolangan dalil eksporti) TZ v1.2, 4.1-bo‘limida keyingi versiyaga qoldirilgan; bu versiyada qurilmagan.
- **Nima yopadi.** Keyingi versiya uchun alohida TZ qarori va dizayn.

<!-- generated:group:deferred -->
Tugallanmagan kodlar: **1**.

| Kod | Holat | Sarlavha |
|---|---|---|
| CON-12 | `not_implemented` | Ixtiyoriy Local Collector — keyingi versiya, mahalliy imzolangan dalil eksporti. |
<!-- /generated:group:deferred -->

## 3. TZ 22: qabul mezonlari QA-01…25 (`qa`)

QA bandlarining hech biri `implemented` emas va hech biri `validated` emas. Laboratoriya dalili bor bandlarda uning sinovlari nomi bilan `acceptanceNote` da keltirilgan; sinovlar mavjudligini `backend/tests/test_remaining_gaps.py` tekshiradi. Quyida har bandni nima yopishi (haqiqiy qabul):

| Band | Haqiqiy qabul uchun kerak |
|---|---|
| QA-01 | Toza Windows 11 x64 VM, Internet uzilgan, imzolangan oflayn installer, oflayn WebView2, kod imzolash sertifikati |
| QA-02 | Tarmoq uzilgan haqiqiy kompyuterda butun oqim; toza VM |
| QA-03 | Domen kontrolleri o‘chirilgan real AD laboratoriyasi |
| QA-04 | Real domen: oddiy hisob va Domain Admin natijalarini solishtirish |
| QA-05 | Real WinRM, AD va SSH hostlar; hisob huquqlari matritsasi |
| QA-06 | Ma’lum laboratoriya inventari (to‘g‘ri javob), «aniqlanishi mumkin» ta’rifi, pilot chegarasi |
| QA-07 | To‘g‘ri javobli real qurilmalar to‘plami, pilot sifat chegaralari |
| QA-08 | Ma’lum zaifliklari bor laboratoriya hostlari, real imzolangan manbalar |
| QA-09 | To‘g‘ri javobi ma’lum natijalar; noto‘g‘ri ijobiy/salbiy o‘lchovi, pilot chegaralari |
| QA-10 | Real tarmoqda paketlarni tashqi tutib olib sanash (qamrovdan tashqariga 0) |
| QA-11 | Windowsdagi haqiqiy o‘rnatish (DPAPI), real kollektorlar, mustaqil ko‘rikda xotira va dump |
| QA-12 | Real sekin seanslar va katta qamrovda to‘xtatish vaqti (yuklama laboratoriyasi) |
| QA-13 | Windowsdagi o‘rnatilgan dasturni majburan to‘xtatish; «sessiya tiklanadi» ma’nosini kelishish |
| QA-14 | Real ko‘p manbali ma’lumot; ko‘p dalilli aktiv identifikatori qarori |
| QA-15 | Real hostda zaiflikni tuzatib qayta tekshirish |
| QA-16 | Real kommutator va simlar bo‘yicha to‘g‘ri xarita |
| QA-17 | Buyurtmachi bilan kelishilgan formatlar; haqiqiy Word, Excel, PDF dasturlarida ochish |
| QA-18 | Ona tilida so‘zlashuvchi mutaxassis ko‘rigi |
| QA-19 | Haqiqiy imzolash kaliti, imzolangan paketlar, toza VMda yangilash/qaytarish |
| QA-20 | Ishlab chiqaruvchi bergan haqiqiy litsenziyalar, toza Windowsda oflayn faollashtirish |
| QA-21 | 250/1000/5000 aktiv va 24 soatlik yuklama laboratoriyasi, pilot talablari |
| QA-22 | Mustaqil xavfsizlik ko‘rigi va jiddiy kamchiliklarni tuzatish |
| QA-23 | Real tarmoqda mustaqil kuzatuv: sun’iy ma’lumot aralashmagani |
| QA-24 | Real kollektor xatolari real qurilmalarda |
| QA-25 | Kuzatuv ostidagi real nozik qurilmalar; ishlab chiqaruvchi tasdiqlagan chegaralar |

<!-- generated:group:qa -->
Tugallanmagan kodlar: **25**.

| Kod | Holat | Sarlavha |
|---|---|---|
| QA-01 | `not_validated` | Toza Windowsga imzolangan oflayn installer orqali o‘rnatiladi. |
| QA-02 | `lab_evidence_only` | Internet uzilganida barcha asosiy funksiyalar ishlaydi. |
| QA-03 | `lab_evidence_only` | Domen mavjud bo‘lmasa audit davom etadi. |
| QA-04 | `lab_evidence_only` | Domain Admin kiritilmasa asosiy audit ishlaydi. |
| QA-05 | `not_validated` | Vakolatli hisob mavjud bo‘lsa tegishli chuqur tekshiruvlar bajariladi. |
| QA-06 | `not_validated` | Nazorat tarmog‘idagi aniqlanishi mumkin bo‘lgan qurilmalarning kamida 95%i topiladi. |
| QA-07 | `not_validated` | Qurilma turlari bo‘yicha tasniflash sifati o‘lchanadi. |
| QA-08 | `not_validated` | Ma’lum laboratoriya kamchiliklari aniqlanadi; patchlar hisobga olinadi. |
| QA-09 | `not_validated` | Noto‘g‘ri ijobiy va salbiy natijalar o‘lchanadi. |
| QA-10 | `lab_evidence_only` | Qamrovdan tashqariga faol so‘rovlar soni — 0. |
| QA-11 | `lab_evidence_only` | Ochiq ko‘rinishda saqlangan maxfiy kirish ma’lumotlari — 0. |
| QA-12 | `lab_evidence_only` | To‘xtatishda yangi vazifalar bekor qilinadi, qisman natija saqlanadi. |
| QA-13 | `lab_evidence_only` | Uzilishdan keyin saqlangan natija va sessiya tiklanadi. |
| QA-14 | `not_validated` | Asossiz dublikatlar yaratilmaydi; dalillar birlashtiriladi. |
| QA-15 | `not_validated` | Qayta tekshiruvda dalil bilan yopiladi; noma’lum holatda yopilmaydi. |
| QA-16 | `not_validated` | Topologiyada tasdiqlangan, taxminiy va noma’lum aloqalar ajratiladi. |
| QA-17 | `lab_evidence_only` | Kelishilgan formatlarda hisobot eksporti ishlaydi. |
| QA-18 | `not_validated` | Uz/ru interfeys va hisobotlar to‘liq, to‘g‘ri ko‘rsatiladi. |
| QA-19 | `lab_evidence_only` | Faqat ishonchli imzolangan, mos yangilanish paketlari qabul qilinadi. |
| QA-20 | `lab_evidence_only` | Oflayn faollashtirish va litsenziya muddati ssenariylari ishlaydi. |
| QA-21 | `not_validated` | Kelishilgan unumdorlik sinovi bajariladi. |
| QA-22 | `not_validated` | Mustaqil xavfsizlik ko‘rigidan o‘tadi; kritik kamchiliklar bartaraf etiladi. |
| QA-23 | `lab_evidence_only` | Haqiqiy audit natijalari imitatsiya qilinmaydi. |
| QA-24 | `lab_evidence_only` | Bitta modul xatosi boshqa modullarni to‘xtatmaydi. |
| QA-25 | `not_validated` | Nozik qurilmalarga majburiy cheklovlar tatbiq etiladi; zararli amal bajarilmaydi. |
<!-- /generated:group:qa -->

## 4. TZ 6.1, 20 va 21

Band-ma-band holat: [TZ_6_20_21_STATUS.md](TZ_6_20_21_STATUS.md). Tugallanmagan qismi:

- **6.1 Segmentatsiya va topologiya.** Real kommutator/router bilan LLDP/CDP/SNMP sinovi (laboratoriya jihozi kerak); kommutatorning har bir portidagi MAC (FDB) jadvali o‘qilmaydi; to‘liq marshrut jadvali (Windows ham) o‘qilmaydi, faqat audit kompyuterining standart shlyuzi mantiqiy bog‘lanish bo‘ladi; firewall jurnallari va vendor konfiguratsiyalari tahlil qilinmaydi. Bu yerda «mos» holati hech qachon berilmaydi (bitta nuqtadan ochiq port ko‘rinmasligi muvofiqlikni isbotlamaydi) va «bloklangan» holati dalil manbasi yo‘qligi uchun berilmaydi: bu ataylab qaror, nuqson emas.
- **20. Ma’lumotlar modeli.** Ko‘p dalilli aktiv identifikatsiyasi (AD GUID, seriya raqami, hostname) va topilma kaliti sifatida «barqaror aktiv ID + check/CVE + xizmat nusxasi» yo‘q: real AD/qurilma dalillari va identifikatsiya siyosati qarorini talab qiladi. AD obyektlarining to‘liq katalog nusxasi saqlanmaydi (ataylab: keraksiz shaxsiy ma’lumot yig‘ilmaydi).
- **21.1 Interfeys.** Barcha ekranlar mavjud; qorong‘i/yorug‘ mavzu, uz/ru va 1280×800, 1366×768, 1920×1080 o‘lchamlari skriptlar bilan tekshirilgan (axe 0, 12 px dan kichik matn yo‘q, 24×24 dan kichik tugma yo‘q). Ona tilida so‘zlashuvchi ko‘rigi yo‘q (QA-18). Klaviatura va ekran o‘qiydigan dastur bilan odam sinovi o‘tkazilmagan: avtomatik tekshiruv qo‘lda foydalanuvchi sinovi o‘rnini bosmaydi.
- **21.2 Nofunksional maqsadlar** (10 soniyada start, 500 ms UI, 250 qurilma/30 daqiqa, 24 soat barqarorlik): **o‘lchanmagan**. Yuklama laboratoriyasi va belgilangan xost kerak (QA-21); natija to‘qilmagan.

## 5. Tashqi resurssiz qolgan kod ishlari

Bular real qurilma talab qilmaydi, ammo hali yopilmagan va ataylab yashirilmaydi:

- Vizual siyosat/hisobot konstruktorining to‘liq UXsi va har bir siyosat maydonini barcha kollektorlarga ulash (SET-09, SET-17).
- SNMP, ONVIF va RESTCONF hisoblari uchun ulanish sinovi (SET-08); manba manzilni WinRM/CIM, Nuclei va IPv6 ga qo‘llash (SET-03).
- Saqlangan almashtirilgan dalil yozuvining o‘z SHA-256 qiymatiga mos kelishi (SEC-20) va SQLite metama’lumotini shifrlash qarori (SEC-05).
- Import faylida bir manzildagi bir nechta qurilmaga aniq bog‘lanmagan topilma import qilinmaydi: u sanaladi va cheklovlarda aytiladi (`importSummary.unassignedFindings`), lekin foydalanuvchiga qaysi qatorlar ekani hali ko‘rsatilmaydi.
- JSON so‘rovi 64 darajadan chuqur o‘ralgan bo‘lsa rad etiladi (400); real foydalanishda bunday so‘rov yo‘q, chegara himoya uchun.

## 6. Bu hujjatni qanday yangilash

1. Katalog yoki `acceptanceNote` o‘zgarsa: `python scripts/remaining_gaps.py --write`.
2. Tekshirish: `python scripts/remaining_gaps.py --check` yoki `python -B -X utf8 scripts/dev.py test backend.tests.test_remaining_gaps`.
3. Yangi tugallanmagan kod yangi guruhga yoki mavjud guruhga `scripts/remaining_gaps.py` ichidagi `GROUPS` ro‘yxatida biriktiriladi; guruhsiz kod skriptni to‘xtatadi.
