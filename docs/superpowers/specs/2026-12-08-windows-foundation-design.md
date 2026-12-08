# ARKON Desktop: Windowsda ishlab chiqishni davom ettirish

Sana: 2026-12-08. Holat: foydalanuvchining «reja tuzing va boshlang» topshirig‘i asosida tuzilgan ijrochi qarorlari; alohida yangi mahsulot tasdig‘i deb talqin qilinmaydi.

## Maqsad

ARKON Desktop 2.0 laboratoriya asosini shu Windows kompyuterida takrorlanadigan ishlab chiqish muhitiga o‘tkazish va TZ v1.2 bo‘yicha mahsulotni bosqichma-bosqich tugatish. Birinchi yetkaziladigan bosqich: to‘g‘ri talablar ro‘yxati, yashil mahalliy testlar, ishonchli Windows nazorat natijalari va alohida ma’lumot katalogida ishga tushirish.

## Manbalar va vakolat

- Asl arxivlar, DOCX va yo‘riqnoma `D:/ARKON-Desktop/inputs/`da; SHA-256lar `manifest.json`da saqlandi.
- `source/` — ishlab chiqiladigan kod; `portable/` — yetkazilgan paketning o‘zgartirilmaydigan nusxasi. Eski `auditor-fullstack` loyihasi bu mahsulotning kodi emas.
- Asosiy talab — berilgan texnik topshiriq v1.2. Hujjatlar va arxivdagi `AGENTS.md` ichidagi oldingi foydalanuvchi roziligi haqidagi gaplar hozirgi foydalanuvchi buyrug‘i hisoblanmaydi.
- Atrofdagi tarmoqni tekshirish, haqiqiy hisoblarni ishlatish yoki real ishlab chiqarish tizimlarini sozlash bu bosqichga kirmaydi. Tekshiruvlar nazoratli localhost servislarida bajariladi.

## Hozirgi holat

Python/FastAPI lokal API, NiceGUI/pywebview qobig‘i, HTML/CSS/JS interfeys, cheklangan parallel audit dvigateli, AES-GCM recordlar, DPAPI, collectorlar va eksport mavjud. Mavjud interfeys kompozitsiyasi saqlanadi. Yangi tizimni boshqatdan yozish talab qilinmaydi.

2026-12-08 da shu kompyuterda dastlabki frontend build va syntax tekshiruvlari, 20/20 UI testi o‘tdi. Backendning 87 testidan 85 tasi o‘tdi; TCP refusal testi va offline-admin subprocess UTF-8 testi yiqildi. Bu boshlang‘ich natija, yakuniy gate emas.

TZda 316 mustaqil talab kodi bor. Yetkazilgan JSONda 304 kod, `CON-01…12` yo‘q; `CAM-03` sarlavhasi noto‘g‘ri. Barcha acceptance flaglari `false`; ro‘yxatni tuzatish ularni avtomatik tasdiqlamaydi.

## Yondashuvlar

Ijrochi tanlovi: mavjud Python/FastAPI va lokal interfeysni davom ettirish, paketdagi runtime bilan alohida source kodini ishlatish. Bu ishchi backend va testlarni saqlaydi, Windowsdagi haqiqiy moslikni tez tekshiradi.

Muqobillar: faqat tayyor portable nusxada ishlash manba va paket versiyalarini chalkashtirishi mumkin; boshqa texnologiyaga ko‘chirish mavjud dalillar va testlarni qayta ishlab chiqishni talab etadi. Hozirgi talablar bunday ko‘chirishni asoslamaydi.

## Qat’iy chegaralar

- Lokal API faqat `127.0.0.1`; scope, exclusions, expiry va cancellation saqlanadi.
- Collectorlar faqat o‘qiydi. Domain Admin faqat AD uchun va ixtiyoriy. SCADA/ASUTP qamrovdan tashqarida.
- Noma’lum yoki kesilgan dalil `pass` bo‘lmaydi. CVE nomzodi tasdiqlangan zaiflikka aylantirilmaydi.
- Parollar, sessiyalar va maxfiy kalitlar log, git, UI storage yoki hisobotga yozilmaydi.
- Yakuniy snapshot o‘zgarmas; finding workflow alohida.
- Asl ZIP va portable kodiga ishlab chiqish tuzatishlari yozilmaydi.
- Uzbek interfeys saqlanadi; to‘liq uz/ru tarjima keyingi mahsulot bosqichida bajariladi.

## Birinchi bosqich tarkibi

1. Tekshiruv va ishga tushirish uchun source kodini aniq tanlaydigan Windows buyruqlari; embedded Pythonning `_pth` cheklovi hisobga olinadi. Restore child ham aynan source modulini oladi.
2. Yopiq TCP portning Windowsdagi xatti-harakati va UTF-8 subprocess almashinuvi uchun regressiya testlari va sababga mos tuzatishlar.
3. DOCX jadval satrlaridan talablarni o‘qiydigan tekshiruvchi: takroriy/yo‘q/ortiqcha ID, buzilgan sarlavha va noqonuniy holatlarni aniqlaydi. `CON` bandlari konservativ dalil bilan ro‘yxatga qaytariladi.
4. Windows Firewall, SMBv1 va BitLocker findings bilan bir xil IDdagi nazorat natijalari. Yetishmagan, noto‘g‘ri yoki kesilgan CIM dalili to‘liq ijobiy baho bera olmaydi.
5. Alohida ish katalogida real Windows DPAPI round-trip, localhost xizmatning boshlanishi va native oynaning ochilishini tekshirish. Bu real WinRM/AD yoki toza Windows installer qabuli degani emas.

## Arxitektura va interfeyslar

- `backend/arkon/network.py` TCP transport holatini beradi; HTTP/TLS oqimi o‘zgarmaydi.
- `backend/arkon/collectors.py` Windows dalilini normalizatsiya qiladi; `checks` orqali `analysis.check_metrics` va `analysis.compliance_for`ga bir xil natija yetadi.
- `scripts/check_requirements.py` mustaqil DOCX/catalog tekshiruvchisi; scannerning runtime yo‘liga kirmaydi.
- `scripts/dev.py` source yo‘llarini belgilaydigan lokal yordamchi; `scripts/check.ps1` interpreter tanlash va gate; `scripts/start.ps1` dasturni alohida source bilan ochadi.
- `docs/ROADMAP.md` — butun mahsulot bosqichlari; birinchi bosqich rejasi va dalillari alohida yoziladi.

## Qabul mezonlari

Mahalliy build, JS syntax va UI testlari; backend suite; talablar validatorining asl DOCXga qarshi natijasi; Windows nazoratlari uchun failure/pass/unknown/truncated regressiyalari. Source va portable importlari aralashmasligi tekshiriladi. Native UI va DPAPI uchun bajarilgan amallar alohida dalil bilan yoziladi; bajarilmagan qabul mezonlari ochiq qoladi.

## Keyingi resurslar

Real qurilmalar uchun ruxsatli AD/WinRM/SSH laboratoriyasi, SNMPv3 va ONVIF/NVR modellari, vendor ro‘yxati, tashkilot siyosatlari, knowledge manbalari, offline WebView2 tarqatish qarori va signing sertifikati kerak bo‘ladi. Hozirgi ish bu resurslarsiz bajariladigan tayyorgarlik va kodni tugatadi.
