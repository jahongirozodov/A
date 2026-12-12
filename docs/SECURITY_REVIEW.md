# Xavfsizlik ko‘rigi: tahdid modeli va mustaqil ko‘rik uchun ro‘yxat (SEC-19)

Bu hujjat **mustaqil xavfsizlik ko‘rigining o‘zi emas**. Ko‘rik hali o‘tkazilmagan. Hujjat ko‘rib chiquvchiga nimani, qaysi kod va test bilan tekshirishni ko‘rsatadi va ARKONning o‘zi biladigan bo‘shliqlarni yashirmay yozadi. SEC-19 shu sababli `not_implemented` holatida qoladi; hujjat va ro‘yxat ko‘rikka tayyorgarlik xolos.

| Savol | Holat |
|---|---|
| Mustaqil ko‘rik o‘tkazilganmi | **Yo‘q.** Ko‘rib chiquvchi, sana va xulosa mavjud emas. |
| Imzolangan installer va bajariladigan fayllar bormi | **Yo‘q.** Kod imzolash sertifikati repozitoriyda ham, bu ishda ham yo‘q (`docs/WINDOWS_PACKAGING.md`). |
| Imzolash va imzoni tekshirish skriptlari bormi | Ha: `scripts/sign_release.ps1`, `scripts/verify_signatures.ps1`, `build_windows.ps1` va `build_setup.ps1` dagi `-RequireSigned`. **Windowsda sertifikat bilan hech qachon ishga tushirilmagan**; ularning matni testlarda statik tekshiriladi (`backend/tests/test_security_review.py`). |
| Windowsda toza VM, haqiqiy WinRM/AD, yuklama | Yo‘l xaritasidagi alohida ishlar; bu hujjat ularni almashtirmaydi. |

## 1. Qamrov

ARKON Desktop — oflayn, faqat o‘qiydigan tarmoq xavfsizligi audit vositasi (Python/FastAPI, NiceGUI/pywebview, SQLite). Ko‘rik quyidagilarni qamrab olishi kerak: lokal API (`backend/arkon/api.py`, `security.py`), saqlash va shifrlash (`storage.py`), sirlar ombori, audit mexanizmi va scope nazorati (`engine.py`, `scope.py`), yangilanish zanjiri (`knowledge.py`, `software_update.py`, `migrations.py`), tashqi ulanishni cheklash (`egress.py`), litsenziya (`license_state.py`), maxfiylikni tozalash (`redaction.py`, `diagnostics.py`), paketlash va imzolash skriptlari.

Qamrovdan tashqarida: SCADA/ASUTP, auditdan o‘tayotgan qurilmalarning o‘z xavfsizligi, Windows/brauzer/.NET/WebView2 kodi, foydalanuvchining kompyuteriga to‘liq (administrator) kirishi bor tajovuzkor.

## 2. Aktivlar

| Aktiv | Qayerda | Himoya |
|---|---|---|
| Audit hisob ma’lumotlari (parol, SSH kaliti, SNMPv3 kalitlari) | `vault` yozuvlari | AES-256-GCM, kalit `master.key`da |
| Domain Admin paroli | faqat dastur xotirasida (standart) | diskka yozilmaydi; 1 soat, audit tugashi, sessiya tugashi yoki qayta ishga tushirish bilan unutiladi |
| Audit natijalari, dalil, topilmalar | `records`, `events` | AES-256-GCM, snapshot o‘zgarmas |
| Amallar jurnali | `events` | HMAC-SHA256 zanjiri, checkpoint |
| Master kalit | `master.key` | Windows: DPAPI (foydalanuvchi doirasi); Linux ishlab chiqish: 0600 fayl (faqat ishlab chiqish himoyasi) |
| Imzolash kalitlari | tashkilotda, **mahsulotda emas** | ochiq kalitlar `trust/` ichida (`knowledge-public.pem`, `license-public.pem`, `software-public.pem`) |
| Zaxira fayli | foydalanuvchi tanlagan joy | parol bilan PBKDF2-SHA256 (600 000) + AES-256-GCM, yaxlitlik manifesti |

## 3. Ishonch chegaralari

1. **Brauzer/WebView ↔ lokal API.** Faqat `127.0.0.1`. Host, Origin, Fetch-Metadata, sessiya cookie va CSRF tekshiriladi.
2. **API ↔ saqlash.** Hamma yozuv shifrlangan; yozuv identifikatorlari, to‘plam nomi va `updated_at` ochiq (3-bo‘limdagi cheklov).
3. **Dastur ↔ audit qilinadigan tarmoq.** Faqat operator ruxsat bergan scope; `egress.py` boshqa manzillarga chiqishni rad etadi.
4. **Dastur ↔ operator fayllari.** Bilim paketi, dastur yangilanishi, litsenziya, zaxira, offline konfiguratsiya dalili: hammasi kirishda tekshiriladi (imzo, xesh, chegara, format).
5. **Dastur ↔ OS.** Oddiy foydalanuvchi huquqi; doimiy administrator rejimi yo‘q.

## 4. Tahdidlar, nazoratlar va dalil

| # | Tahdid | Nazorat | Kod | Test |
|---|---|---|---|---|
| T1 | Boshqa veb-sayt yoki lokal jarayon API orqali audit boshlaydi | loopback, Host/Origin/Fetch-Metadata, sessiya, CSRF, rol tekshiruvi | `security.py`, `api.py` | `test_api.py`, `test_privileged_reauth.py` |
| T2 | Parol taxmini | Argon2id, urinishlar cheklovi (`check_attempt`, 5 daqiqada 6 ta), akkaunt bloklash | `security.py`, `storage.authenticate` | `test_api.py` |
| T3 | Diskdagi ma’lumot bazasini o‘qish | har yozuv AES-256-GCM (AAD = to‘plam+id), WAL ham shifrlangan qiymat saqlaydi | `storage.py` | `test_backup_integrity.py` (DB, WAL, kalit fayli, zaxira fayli bo‘yicha oddiy matn tekshiruvi) |
| T4 | Zaxira faylini o‘qish yoki o‘zgartirish | parol, tasodifiy tuz va nonce, GCM teg, yaxlitlik manifesti; tiklash jonli ma’lumotga tegmasdan oldin tekshiradi, bitta tranzaksiya | `storage.backup/restore` | `test_backup_integrity.py` |
| T5 | Jurnalni yashirincha o‘zgartirish | HMAC zanjiri, tekshirish endpointi, checkpoint, buzilgan jurnal ko‘rinadi va hech qachon jimgina tuzatilmaydi | `storage.verify_log/log_checkpoint`, `api.py` | `test_log_integrity.py` |
| T6 | Sirlarning log, xato matni, hisobot, eksport yoki diagnostikaga tushishi | yagona `redaction.py`; jurnal yozuvlari, snapshot, hisobot maskasi, xato javoblari va diagnostika paketi bir qoidadan o‘tadi | `redaction.py`, `diagnostics.py` | `test_redaction.py`, `test_diagnostics.py` |
| T7 | Yuqori vakolatli (Domain Admin) hisobning suiiste’moli | parol standart xotirada; har ishlatishda operator o‘z parolini qayta kiritadi; sessiya tugasa unutiladi | `storage.py`, `security.py`, `api.reauthenticate` | `test_privileged_reauth.py`, `test_domain_admin_session.py` |
| T8 | Soxta bilim paketi / CVE bazasi | Ed25519, mahkamlangan ochiq kalit, ketma-ketlik (rollback himoyasi), atomik almashtirish, oldingisi saqlanadi | `knowledge.py` | `test_knowledge_package.py`, `test_software_update.py` |
| T9 | Soxta dastur yangilanishi | Ed25519 imzo JSON o‘qilishidan oldin tekshiriladi, ruxsat etilgan yo‘llar ro‘yxati, har fayl xeshi, versiya/platforma qoidasi, zip bomba chegaralari, jurnal bilan atomik qo‘llash, xato yoki uzilishda avtomatik qaytarish | `software_update.py` | `test_software_update.py` |
| T10 | Yangilash yoki sxema ko‘chirishida ma’lumot yo‘qolishi | ko‘chirishdan oldin tekshirilgan nusxa, tekshiruvdan o‘tmasa nusxadan tiklash, uzilgan ko‘chirish keyingi ishga tushishda hal qilinadi | `migrations.py` | `test_migrations.py` |
| T11 | Dastur tashqariga ma’lumot yuboradi (telemetriya, kutilmagan ulanish) | telemetriya yo‘q; Python soketlari default-deny, faqat audit scope; kod ichida tarmoq modullari va URL xostlari ro‘yxati testda qotirilgan | `egress.py`, `engine.py` | `test_egress.py`, `test_network_surface.py` |
| T12 | Audit yozishga yoki scopedan chiqishga o‘tadi | har so‘rov `scope.py` va istisnolar bo‘yicha tekshiriladi; yo‘naltirish va topilgan manzillar scopega qo‘shilmaydi; audit o‘zi boshlanmaydi | `scope.py`, `engine.py` | `test_engine.py` va boshqa kollektor testlari |
| T13 | Noto‘g‘ri yoki chala dalil «o‘tdi» bo‘lib qoladi | noma’lum, kesilgan, yaroqsiz yoki takroriy dalil hech qachon pass emas; CVE moslik nomzod; qamrov va muvofiqlik alohida | `analysis.py` va nazorat modullari | tegishli `test_*_controls.py` |
| T14 | Zararli uchinchi tomon komponenti | pinlangan va xeshlangan lock, SBOM, ma’lum zaifliklarni oflayn solishtirish | `scripts/generate_sbom.py`, `scripts/dependency_audit.py` | `test_supply_chain.py` |
| T15 | Soxta yoki o‘zgartirilgan installer | Authenticode imzo, imzoni tekshirish | `scripts/sign_release.ps1`, `verify_signatures.ps1` | faqat statik matn testi; **haqiqiy imzo yo‘q** |

## 5. Ma’lum cheklovlar (ko‘rib chiquvchi ularni ko‘rishi kerak)

1. **Bazaning ochiq metadatasi.** Yozuv matnlari shifrlangan, lekin `collection`, yozuv identifikatori va `updated_at` ochiq. Foydalanuvchi nomlari, aktiv kalitlari (`tur:kalit`) va audit identifikatorlari indeksda ko‘rinadi. Butun fayl shifrlanmaydi (SQLCipher yo‘q). Shu sababli SEC-05 `partial`.
2. **Linuxdagi master kalit.** Windowsda DPAPI foydalanuvchi kaliti bilan o‘ralgan. Linuxda u faqat 0600 ruxsatli oddiy fayl; bu faqat ishlab chiqish himoyasi. Fayl tizimiga o‘qish huquqi bor kishi bazani ocha oladi.
3. **Jurnalning oxirini olib tashlash.** Tashqi checkpointsiz aniqlanmaydi (kalitni bilgan tajovuzkor butun zanjirni qayta yoza oladi, ammo checkpoint buni ko‘rsatadi). Checkpointni ma’lumotlar papkasidan tashqarida saqlash operatorga bog‘liq.
4. **`egress.py` faqat Python soketlarini qamraydi.** PowerShell, Nuclei kabi ishga tushiriladigan tashqi dasturlar qo‘riqchidan tashqarida (ularga faqat audit manzili beriladi). Windowsda asyncio Proactor past darajali chaqiruvlari Python soket usullarini chetlab o‘tishi mumkin; bu Windowsda tekshirilmagan.
5. **Dastur yangilanishi.** Faqat portable/manba joylashuvida qo‘llanadi; PyInstaller `compiled` paketi o‘rnida o‘zgartirilmaydi (u installer bilan yangilanadi). Yangilanish zanjiri Windowsda, haqiqiy imzo kaliti va toza VMda sinalmagan. `trust/software-public.pem` ni tashkilot o‘zi joylashi kerak; kalit bo‘lmasa yangilanish qabul qilinmaydi.
6. **Imzo.** Imzolangan artefakt yo‘q. Vaqt tamg‘asi serveri tarmoq talab qiladi; oflayn imzolashda tamg‘asiz imzo sertifikat tugagach yaroqsiz bo‘ladi.
7. **SBOM qamrovi.** Python wheel ichidagi uchinchi tomon JavaScript (NiceGUI front-end kutubxonalari), Windows, .NET va WebView2 sanab chiqilmagan. Ba’zi Python paketlarida wheel metadatasi litsenziyani aytmaydi (`arkon:componentsWithoutLicence`). Zaiflik tekshiruvi faqat operator keltirgan ma’lumotdagi yozuvlarni topadi; bundled CPython unga kirmaydi.
8. **Yuqori vakolatli hisob.** Re-autentifikatsiya operatorning o‘z parolini so‘raydi; sessiya o‘g‘irlangan, parol ma’lum bo‘lgan tajovuzkorni to‘xtatmaydi. Audit boshlanganda parol dvigatel xotirasida audit tugaguncha turadi.
9. **Real qurilmalar.** WinRM, AD, vendor API, kamera, printer bilan ishlash kontrolli localhost xizmatlarida sinalgan; real qurilmada emas.

## 6. Mustaqil ko‘rib chiquvchi uchun ro‘yxat

Har bandni ko‘rib chiquvchi o‘zi bajaradi va dalilini yozadi. Belgilanmagan band — bajarilmagan band.

**Ishonch chegarasi va API**
- [ ] `127.0.0.1` dan boshqa interfeysga bog‘lanish yo‘qligini tekshirish (`run_arkon.py`, uvicorn sozlamasi).
- [ ] Host/Origin/Fetch-Metadata va CSRF har yozuvchi endpointda majburiyligini (`session_for(..., write=True)`) to‘liq ro‘yxat bilan solishtirish.
- [ ] Rol cheklovlari (`admin`, `auditor`, `viewer`) har endpointda to‘g‘ri; `GET /api/diagnostics`, `/api/logs/checkpoint`, `/api/software-update*` faqat administrator.
- [ ] Sessiya muddati, parol urinishlari cheklovi va akkaunt bloklashni sinab ko‘rish.

**Saqlash va sirlar**
- [ ] Bazaning oddiy matn izlarini mustaqil usulda qidirish (`strings`, WAL, vaqtinchalik fayllar, `-journal`).
- [ ] Zaxira yaxlitlik manifestini va PBKDF2/GCM parametrlarini ko‘rib chiqish; buzilgan zaxira jonli ma’lumotga tegmasligini tasdiqlash.
- [ ] Domain Admin parolining xotiradan chiqishi: logout, bo‘sh turish, 1 soat, audit tugashi, qayta ishga tushirish.
- [ ] 5-bo‘limdagi 1 va 2 cheklov qabul qilinadimi yoki bartaraf etilishi kerakmi — qaror.

**Audit chegaralari**
- [ ] Hech bir kollektor yozish buyrug‘ini yubormaydi (WinRM, SSH buyruq ro‘yxati, LDAP, SNMP, ONVIF, RESTCONF); parol taxmini yoki standart parol bilan kirish yo‘q.
- [ ] Har tarmoq so‘rovi scope/istisno tekshiruvidan o‘tadi; yo‘naltirish va topilgan manzillar kuzatilmaydi.
- [ ] Natija «o‘tdi» bo‘lishi uchun yaroqli dalil kerak; kesilgan va noma’lum dalil pass emas.

**Yangilanish va ishonch**
- [ ] `software_update.py`: imzo tekshiruvi JSON o‘qishdan oldin; yo‘l ro‘yxati; zip chegaralari; qo‘llash jurnali; uzilishda qaytarish. Kodni va testlarni o‘qib chiqish.
- [ ] `knowledge.py` rollback himoyasi (ketma-ketlik) va atomik almashtirish.
- [ ] Ochiq kalit qanday joylanadi va almashtiriladi (`trust/README.md`); maxfiy kalit hech qayerga kirmaydi (repozitoriy testi `test_security_review.py`).
- [ ] `migrations.py`: nusxa, tekshiruv, tiklash.

**Tashqi ulanish**
- [ ] `egress.py` qamrovi va cheklovlari (5-bo‘lim, 4-band); Windowsda Proactor hodisasi.
- [ ] Telemetriya yo‘qligini tarmoq trafigi bilan tasdiqlash (toza VMda paket tahlilchisi).

**Ta’minot zanjiri**
- [ ] `requirements-windows.lock` xeshlari PyPI bilan mos; `scripts/generate_sbom.py --check` o‘tadi.
- [ ] `scripts/dependency_audit.py` yangi advisory ma’lumoti bilan ishga tushiriladi; topilmalar baholanadi (`docs/SBOM_AND_ADVISORIES.md`).
- [ ] Litsenziyasi noma’lum komponentlar ko‘rib chiqiladi.

**Imzo va paketlash (Windows)**
- [ ] Haqiqiy sertifikat bilan `scripts/sign_release.ps1` ishga tushiriladi; `scripts/verify_signatures.ps1 -RequireSigned -RequireTimestamp -ExpectedThumbprint …` o‘tadi.
- [ ] Installer toza VMda o‘rnatiladi, yangilanadi, o‘chiriladi; foydalanuvchi ma’lumotlari paketga kirmaydi (`build_setup.ps1` tekshiruvlari).
- [ ] SmartScreen/antivirus bilan xatti-harakat.

## 7. Natijani qayd etish

Ko‘rib chiquvchi quyidagilarni shu hujjatga yoki unga havola qilingan hisobotga yozadi: ism/tashkilot, sana, ko‘rilgan versiya (`backend/arkon/__init__.py`) va commit, ro‘yxatning bajarilgan bandlari, topilmalar (jiddiylik, tavsif, holat), qabul qilingan qoldiq xavflar. Shundan keyingina SEC-19 holati ko‘rib chiqiladi; kod yoki test buni o‘zgartirmaydi.
