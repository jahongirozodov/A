# ARKON Desktop 2.0

2026-12-08: Windows 2.0.1 paketini yig‘ish, yangilash va oldingi versiyaga qaytish [tarqatish qo‘llanmasi](docs/WINDOWS_PACKAGING.md)da. Shu kompyuterdagi natijalar [tekshiruv dalili](docs/WINDOWS_PACKAGING_VERIFICATION_2026-12-08.md)da, qolgan bosqichlar [yo‘l xaritasi](docs/ROADMAP.md)da. Quyidagi tavsif dastlabki yetkazib berish tarixiga tegishli.

2026-12-10: yakuniy paket (TZ 22). Barcha 316 katalog bandi bo‘yicha tugallanmagan va tasdiqlanmagan hamma narsa sababi va uni nima yopishi bilan [docs/REMAINING_GAPS.md](docs/REMAINING_GAPS.md)da; undagi raqamlar `python scripts/remaining_gaps.py` orqali katalogdan hisoblanadi. Hech bir band `validated` emas: QA-01…25 uchun faqat nazoratli localhost laboratoriya dalili bor (`backend/tests/test_acceptance_lab.py` va katalogdagi `acceptanceNote`), real qurilma, toza VM, imzolash, yuklama va mustaqil ko‘rik natijalari yo‘q. Joriy holat va keyingi qadamlar [yo‘l xaritasi](docs/ROADMAP.md)da.

**GitHub talab qilinmaydi.** Bu loyiha tasdiqlangan desktop dizaynini haqiqiy lokal audit xizmati bilan birlashtiradi: hisobga kirish → ruxsatli doira → tekshiruv → dalillar → tarix → hisobot.

## Windows paketini ochish

1. `ARKON_Desktop_Windows_x64_v2.0.zip` arxivini to‘liq alohida papkaga chiqaring. ZIP ichidan ishga tushirmang.
2. `START_ARKON.cmd` ni oching. Python va kutubxonalar `runtime` ichiga qo‘shilgan.
3. Birinchi oynada mahalliy administrator nomi va kamida 12 belgili parol yarating. Tayyor login/parol yo‘q.
4. `Yangi audit` → aniq IP/CIDR/oraliq → istisnolar → ruxsat muddati → boshlash.
5. Natijani Auditlar, Qurilmalar, Topilmalar va Hisobotlar bo‘limlarida ko‘ring.

Desktop qobig‘i uchun Windows WebView2 va .NET mavjud bo‘lishi kerak. Ular tizimda bo‘lmasa, `START_BROWSER.cmd` shu haqiqiy lokal xizmatni brauzerda ochadi. Brauzer rejimi ham `127.0.0.1` bilan ishlaydi. Dasturga internet domeni, hosting, GitHub yoki tashkilot domeniga qo‘shilish shart emas. Windows native paketining ushbu nusxasi bu Linux muhitida yig‘ilgan; toza Windowsda ishga tushirish qabul sinovi **hali bajarilmagan**.

## Nimalar amalga oshirilgan

| Yo‘nalish | Ishlaydigan imkoniyat |
|---|---|
| Audit oqimi | Bitta avtomatik audit; scope va expiry nazorati; DNS natijasini IPga mahkamlash; istisnolar; parallelizm; pauza/davom/to‘xtatish; checkpoint |
| Tarmoq | Haqiqiy TCP javoblari, HTTP HEAD, SSH banner, TLS sertifikati/ishonch holati; avtomatik redirect kuzatilmaydi |
| Hisobli tekshiruv | Windows CIM/WinRM HTTPS, Linux SSH, AD LDAPS; SNMPv3 authPriv; ONVIF HTTPS read-only collector |
| Ma’lumot | Shifrlangan SQLite recordlari, Windows DPAPI kaliti, Argon2id hisob parollari, credential vault, 3 rol |
| Natijalar | Qurilma/xizmat dalillari, noma’lum va cheklangan holatlar, topilma tarixi, mas’ul, muddat, dalil bilan yopish |
| Hisobot | PDF, DOCX, XLSX, HTML, JSON, CSV; SVG/PNG kuzatuv xaritasi; 6 hisobot turi |
| Boshqaruv | Audit tarixi, inventar o‘zgarishi, taqqoslash, risk matritsasi, siyosat va normativ bandlar muharriri |
| Oflayn ish | Imzolangan bilimlar paketi va litsenziya tekshiruvi, `.arkreq`, shifrlangan zaxira/tiklash, jurnal yaxlitligi |

Hisob tanlanmasa ichki konfiguratsiya tekshiruvlari **cheklangan** bo‘ladi. Domain Admin ixtiyoriy va faqat AD collector uchun ishlatiladi; endpointlarga avtomatik uzatilmaydi. SSHda ishonchli host key, TLSda haqiqiy sertifikat talab etiladi. Tekshiruvlar qurilma sozlamalarini o‘zgartirmaydi. SCADA/ASUTP qurilmalari audit doirasiga kiritilmaydi.

## Muhim yetkazib berish chegarasi

Bu **ishlaydigan laboratoriya versiyasi**. TZ v1.2 ning barcha 316 katalog bandi to‘liq qabul qilingan production mahsulot deb belgilanmagan. Asosiy ish oqimi va mavjud adapterlar kodga ulangan. Barcha vendorlar, Windows/AD/Linux qurilmalari, NVR kanallari/yozuv holati, kengaytirilgan GPO/AD CS/EDR, Nuclei, ruscha tarjimaning to‘liqligi va ona tili ko‘rigi (interfeys va hisobotlar ruscha ishlaydi, lekin dalil gaplarining bir qismi o‘zbekcha qoladi; `docs/I18N.md`), imzolangan installer, real tarmoq unumdorligi va mustaqil xavfsizlik ko‘rigi hali to‘liq tasdiqlanmagan. `docs/REQUIREMENTS_STATUS.md` va `docs/check-catalog.json` tafsilotlarni ajratadi.

Bilimlar bazasi va tijorat litsenziyasi uydirma ma’lumot bilan to‘ldirilmagan. Ishonchli ochiq kalitlar va haqiqiy imzolangan paket berilmasa import rad etiladi. Aniq mahsulot/versiya mosligi ham tuzatishlar va konfiguratsiya tekshirilmaguncha **CVE nomzodi**; tasdiqlangan zaiflik emas. Umumiy xavfsizlik foizi noma’lum tekshiruvlar hisobiga oshirilmaydi.

## Manbadan ishga tushirish

Linuxdagi integratsiya sinovlari Python 3.12.16 bilan bajarildi. Windows portable runtime — rasmiy SHA-256 orqali tekshirilgan Python 3.14.10 x64; bu uchun Windowsga mos dependency lock ajratilgan. Oldingi TZdagi Python 3.12/3.13 tanlovi yakuniy PoC qarori sifatida ochiq qoldirilgan edi; paketda mavjud yangilangan Windows binary ishlatilgan.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install -r requirements.txt
python run_arkon.py --browser
```

Native Windows qobig‘i:

```powershell
python -m pip install -r requirements-native.txt
python run_arkon.py --native
```

Interfeysni tahrirlash:

```bash
npm run build
npm run check
npm test
python -m unittest discover -s backend/tests -v
```

`index.html` yig‘ilgan fayl. `file://` orqali ochilganda u dizayn namunasini ko‘rsatadi. Haqiqiy audit `run_arkon.py` lokal xizmati orqali ishlaydi. Namuna fixture rejimi UI regressiya sinovlari uchun saqlangan va haqiqiy audit natijasiga qo‘shilmaydi.

## Fayllar

| Manzil | Vazifasi |
|---|---|
| `src/` | Tasdiqlangan HTML/CSS/JS interfeysi va real API klienti |
| `backend/arkon/` | API, xavfsizlik, dvigatel, collectorlar, storage, hisobotlar |
| `backend/tests/`, `tests/` | Backend va fixture regressiya sinovlari |
| `tools/offline_admin.py` | Tashqi ishonchli muhitda kalit/paket/litsenziya tayyorlash |
| `scripts/` | Yig‘ish, Windows portable/installer yordamchilari; `remaining_gaps.py` katalogdan qolgan ishlar raqamlarini hisoblaydi |
| `trust/` | Faqat tasdiqlangan ochiq kalitlar uchun joy |
| `docs/` | Arxitektura, ishga tushirish, imkoniyatlar, tekshiruv natijalari va qolgan ishlar ([REMAINING_GAPS.md](docs/REMAINING_GAPS.md)) |
| `design/approved-reference.png` | Foydalanuvchi tasdiqlagan kompozitsiya |

Foydalanuvchi ma’lumotlari odatda `%LOCALAPPDATA%\ARKON` ichida; Linuxda `~/.local/share/arkon`. `--data-dir` bilan alohida laboratoriya katalogi tanlanadi. Paketga foydalanuvchi bazasi, parollar, test ish kataloglari yoki imzolash maxfiy kaliti kiritilmagan.
