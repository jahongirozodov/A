# ARKON Desktop 2.0.1 Windows tarqatish rejasi

**Maqsad.** 1-bosqichdagi Windows manbasidan takror yig‘iladigan portable ZIP va foydalanuvchi uchun oflayn Inno Setup paketini olish. Sinov ma’lumotlari bilan yangilash, oldingi versiyaga qaytish va o‘chirishni tekshirish.

**Asos.** TZ v1.2 va [2-bosqich](../../ROADMAP.md). Mavjud lokal FastAPI, NiceGUI va SQLite arxitekturasi saqlanadi. Portable ZIP avvalgi SHA-256 bilan tasdiqlangan Python runtime va joriy manbadan yig‘iladi. Inno Setup portable yoki PyInstaller papkasidan paket oladi. Oflayn WebView2 uchun Microsoft Evergreen Standalone x64 va uning tasdiqlangan Authenticode imzosi ishlatiladi. Kod imzosi alohida nashr talabi bo‘lib qoladi.

## Ishlar

- [x] `rebuild_portable.py` bilan pinned runtime arxividan toza ZIP yig‘ish. Bir xil manbadan ikki yig‘im SHA-256 bo‘yicha teng, app fayllari joriy manbadan, kataloglar va nomlar tekshiriladi.
- [x] Windows `--require-hashes` build va venv kirishlarini, oflayn wheelhouse va ikkita installer layoutini tekshirish. Frontend va backend tekshiruvlari yig‘ishdan oldin ishlaydi.
- [x] `storage.py`da SQLite sxema versiyasini joriy qilish. Eski baza saqlangan qiymatlar va audit jurnalini yo‘qotmasdan ochiladi. Yangiroq sxema rad etiladi. Hozirgi rollback bir xil ma’lumot formatiga ega 2.0.0 va 2.0.1 orasida tekshiriladi.
- [x] Inno installer va WebView2 qo‘shiladigan build buyrug‘ini tayyorlash. Yangilashda ma’lumot katalogi ilova katalogidan tashqarida bo‘ladi. Installer bir sessiyada oldingi versiyani o‘rnatish, keyin yangisiga o‘tish va ayni test bazasi bilan orqaga qaytish orqali tekshiriladi.
- [x] Lokal test, artifact SHA-256 va o‘rnatish amallarini hujjatlashtirish. Windows VM mavjudligi va real installer/shartlilikni dalilga qarab qayd etish.
- [ ] Toza, interneti uzilgan Windows VMda WebView2 Standalone birinchi o‘rnatilishini qabul qilish. Bu hostda sinov uchun Windows Sandbox yoki mavjud Windows VM topilmadi.

## Ko‘rikda tekshiriladigan holatlar

- Runtime arxivi xeshi yoki dependency lock mos kelmasa, yangi artifact yaratilmasligi.
- Yo‘l va nomdagi Windows bo‘shliqlari bilan paketlash, o‘rnatish va ishga tushirish ishlashi.
- WebView2 yuklagichi tasdiqlangan xesh va imzoga mos bo‘lishi. Runtime bor hostda qayta o‘rnatilmasligi.
- Eski shifrlangan yozuvlar yangilashda qayta yozilmasligi. Yangi sxemali baza eski migratsiya yo‘lidan o‘tmasligi.
- Installer o‘chirilganda alohida audit bazasi saqlanishi.

## Tekshiruv

`scripts/check.ps1`, portable yig‘imlarni ikki marta xeshlash, Inno kompilyatorining chiqish kodi, localhost bootstrap versiyasi, vaqtinchalik bazadagi yozuv va audit jurnali, izolatsiyalangan o‘rnatish va o‘chirish jurnali.
