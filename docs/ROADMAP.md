# ARKON Desktop — to‘liq ishlab chiqish yo‘l xaritasi

Asos: TZ v1.2, 2026-11-26. Ish joyi: `D:/ARKON-Desktop/source`. Boshlangan sana: 2026-12-08.

`implemented` — kod borligi, `validated` — tegishli qabul sinovi dalili. Ular alohida yuritiladi. Har bosqichda katalogdagi band, kod, avtomatik test va real laboratoriya dalili bog‘lanadi. To‘liq mahsulot barcha tegishli mezonlar bajarilgandan keyin qabul qilinadi.

| Bosqich | Yetkaziladigan natija | Kod/soha | Tugash mezoni |
|---|---|---|---|
| 1. Windows asosi | Takrorlanadigan source ish muhiti, to‘liq katalog, boshlang‘ich Windows xatolari tuzatilgan | `scripts/`, `network.py`, `collectors.py`, testlar, katalog | Mahalliy gate yashil; source importlari aniq; DPAPI/native holati dalilda |
| 2. Tarqatish va yangilash | Hashed dependency lock, portable/compiled installer yo‘llari, offline WebView2, update/rollback, DB migratsiya | package/build skriptlari, `storage.py`, installer | Toza Windows VMda internet uzilgan install/start/update/rollback/uninstall; ma’lumot saqlanadi |
| 3. Discovery va inventar | Adapter/route/DNS preflight, ruxsatli ARP/ICMP/TCP/UDP discovery, barqaror aktiv identifikatori va import | `scope.py`, `network.py`, `engine.py`, `imports.py`, UI | Ma’lum laboratoriya inventari bilan QA-06; scope tashqarisiga 0 faol so‘rov; noma’lumlar ochiq |
| 4. Windows/Linux/AD | Katalog bo‘yicha dalilli, applicability va huquq holati aniq nazorat paketlari | `collectors.py`dan ajratiladigan platforma modullari, rule testlari | Ijobiy/salbiy/noma’lum testlar; real WinRM, distro va AD moslik matritsasi |
| 5. Tarmoq va qurilmalar | SNMPv3/vendor, VLAN/ACL, LLDP/CDP, printer/IoT, kamera/NVR/retention | `snmp.py`, `onvif.py`, yangi vendor adapterlari | Qo‘llab-quvvatlangan model/firmware ro‘yxati; har modelda o‘qish dalili; sezgir qurilmaga yozish yo‘q |
| 6. Zaiflik bilimlari | Feed builder, CPE/version range/backport, MSRC/vendor/KEV/EPSS, qayta tekshiruv va dedup | `knowledge.py`, `analysis.py`, offline tools | Imzo/rollback testlari; versiya mosligi candidate; tasdiq darajasi dalil bilan; V2 uchun alohida ruxsat |
| 7. Operator va hisobot | Siyosat/hisobot konstruktori, risk kalibrlash, normativ xarita, uz/ru, dalilli topologiya | UI, `analysis.py`, `reports.py` | 6 maqsad va barcha eksport formatlari; qamrovdan ajratilgan compliance; foydalanuvchi oqimi sinovlari |
| 8. Ishlab chiqarish qabuli | Imzolangan dastur/update, threat model, SBOM/litsenziya ko‘rigi, yuklama, pilot | Butun tizim | Toza VM matritsasi, 250/1000/5000 aktiv va 24 soat sinovi, mustaqil xavfsizlik ko‘rigi, kelishilgan pilot |

## Amalga oshirish tartibi

2026-12-08: 1-bosqichda Windowsdagi native oyna, DPAPI va 316 bandli talablar katalogi tekshirildi. [1-bosqich dalili](WINDOWS_BASELINE_2026-12-08.md)

2-bosqichda 2.0.1 portable ZIP va WebView2 bilan oflayn installer yig‘ildi. Shu Windowsda o‘rnatish, yangilash, 2.0.0 ga qaytish va o‘chirish saqlangan profil bilan tekshirildi. Toza VMda internet uzilgan holda yangi WebView2 o‘rnatilishi va imzolangan tarqatish qabuli ochiq. [Paketlash](WINDOWS_PACKAGING.md) · [2-bosqich dalili](WINDOWS_PACKAGING_VERIFICATION_2026-12-08.md)

3-bosqichda Windows qo‘shnilar keshidan import, IP/MAC kuzatuvlarini ajratish va «Qurilmalar» sahifasidan mahalliy jadvalni bevosita avtomatik o‘qish ishlaydi. To‘liq tarmoq qamrovi bo‘yicha QA-06 o‘lchovi ochiq. [Import bosqichi](superpowers/plans/2026-12-08-device-inventory.md) · [Avtomatik yangilash rejasi](superpowers/plans/2026-12-08-automatic-inventory.md) · [Foydalanish yo‘li](LOCAL_API.md#inventarni-avtomatik-yangilash)

4-bosqich Defender va BitLocker, Linux SSH, vaqt va SELinux, AD domen parol siyosati nazoratlaridan boshlandi. Real WinRM, Linux distributivlari va AD laboratoriyasida qabul sinovlari ochiq. [Birinchi paket](superpowers/plans/2026-12-08-platform-controls.md)

4-bosqichning navbatdagi paketida Defender bazasi yoshi, Windows Firewall va SMB konfiguratsiyasi, SSH va NTP sozlamalari, AD funksional darajalari va LDAPS ulanishi baholanadi. Ayrim o‘lchovlarga tashkilot mezonlari qo‘llanadi. [Nazoratlar rejasi](superpowers/plans/2026-12-08-platform-policy-controls.md) · [Tashkilot mezonlarini sozlash](LOCAL_API.md#platforma-nazoratlari-mezonlari)

UAC, Secure Boot, AppArmor va AD maxsus parol siyosati ta’riflari uchun oflayn konfiguratsiya nazorati qo‘shildi. Import natijasi audit tarixida saqlanadi. [Oflayn nazoratlar rejasi](superpowers/plans/2026-12-08-platform-configuration-evidence.md) · [Import formati](LOCAL_API.md#platforma-konfiguratsiyasi-dalilini-import-qilish)

5-bosqichning birinchi paketida boshqaruv VLAN/ACL, printerda yakunlangan ishlarni saqlash, IoT bulut xizmati va NVR saqlash rejimi uchun oflayn dalillar qo‘shildi. To‘liq vendor va model matritsasi, VLAN/ACL siyosati, LLDP/CDP hamda NVR kanal, disk va amaldagi yozuv saqlanishi bo‘yicha qabul ochiq. [5-bosqich rejasi](superpowers/plans/2026-12-08-network-device-controls.md) · [Qurilma dalili formati](LOCAL_API.md#qurilma-konfiguratsiyasi-dalilini-import-qilish)

5-bosqichning navbatdagi paketi modelga bog‘langan SNMPv3 orqali statik VLAN va LLDP/CDP jadvallarini, tekshirilgan HTTPS RESTCONF orqali IETF ACL dalilini o‘qiydi. Profil mosligini apparat modeli va dastur versiyasi bo‘yicha tasdiqlash ochiq. [Bevosita o‘qish rejasi](superpowers/plans/2026-12-08-direct-network-device-evidence.md) · [Hisob va model sozlamalari](LOCAL_API.md#vlan-acl-va-qoshni-jadvallarini-qurilmadan-oqish)

6-bosqichning birinchi paketida imzolangan oflayn CVE bazasi aniq versiya, ikki chegarali raqamli oraliq va aniq istisno qoidalarini qabul qiladi. Audit bitta tekshirilgan paketga tayangan holda to‘liq inventar dalilini solishtiradi. Moslik qurilma oynasi va texnik hisobotda nomzod sifatida ko‘rinadi. [6-bosqich rejasi](superpowers/plans/2026-12-08-signed-cve-knowledge.md) · [Nashr va import](OFFLINE_TRUST.md#oflayn-cve-paketi)

Navbatdagi paketda emitent NVD va MSRC ma’lumotlarini rasmiy API’lardan yig‘adi. Imzolangan bog‘lanishlar asosida CPE shartlari baholanadi. Debian Security Tracker tuzatish chegaralari to‘liq Debian manba versiyasi va reliz dalili bilan solishtiriladi. Ubuntu/RPM tuzatish qoidalari, to‘liq vendor versiya tartiblari va Windows UBR bo‘yicha tasdiq ochiq. [Manbalar va qoidalar rejasi](superpowers/plans/2026-12-08-cve-publishers-cpe-backports.md) · [Emitent yo‘riqnomasi](OFFLINE_TRUST.md#rasmiy-manbalardan-yigish)

Keyingi paketda 1.3 sxemasi emitent tekshirgan Ubuntu va RPM tuzatish yozuvlarini qabul qiladi. Ubuntu chegarasi dpkg tartibida, RPM chegarasi epoch, `~` va `^` qoidalari bilan rpm tartibida baholanadi. RPM manba paketi `%{SOURCERPM}` va `os-release` relizidan olinadi. Windows yig‘uvchisi build raqami va UBR qiymatini registrydan faqat o‘qiydi. MSRC tuzatish buildi shu build qatori bilan solishtiriladi. Ubuntu va Red Hat ma’lumotlarini rasmiy manbadan yig‘ish, real WinRM, RHEL va Ubuntu laboratoriyasidagi qabul ochiq. [Tuzatish chegaralari rejasi](superpowers/plans/2026-12-08-distribution-fixes-windows-ubr.md) · [Yozuv formati](OFFLINE_TRUST.md#ubuntu-va-rpm-tuzatish-yozuvlari)

2026-12-08: TZ 12.2-bo‘limdagi ichki veb-xizmat nazoratlari (WEB-01…12) qo‘shildi. Audit belgilangan veb-portga bitta HEAD so‘rovi yuboradi (HTTPS da faqat sertifikat tekshiruvdan o‘tganda), har bir HTTPS portda SSLv2, SSLv3, TLS 1.0, 1.1, 1.2 va 1.3 uchun alohida qo‘l siqish bajaradi va sertifikat kaliti hamda imzosini o‘qiydi. Sarlavha, cookie, banner va boshqaruv belgilari javobning o‘ziga havola qiluvchi dalil bilan baholanadi; yo‘naltirishga ergashilmaydi, cookie qiymati va autentifikatsiya nonce‘lari saqlanmaydi. Sinab bo‘lmagan, noaniq yoki kesilgan dalil hech qachon `pass` bo‘lmaydi. Tashkilot siyosati `platformThresholds` (sertifikat va HSTS muddati), `webAccess` (WEB-10) va `forbiddenSoftware` (WEB-11) orqali tatbiq etiladi; imzolangan bilim paketi `web-banner` dalil turi bilan WEB-08 uchun CVE nomzodlarini beradi. WEB-03, WEB-04 va WEB-06 `implemented`; qolgan bandlar `partial`: ishonchsiz HTTPS xizmatda sarlavha va cookie o‘qilmaydi, HTTP so‘rovi aniq veb-port ro‘yxatidan tashqariga yuborilmaydi, boshqaruv interfeysi faqat belgi sifatida, qo‘llab-quvvatlash muddatlari bazasi va veb-mahsulotlar uchun CVE ma’lumoti yo‘q. Real qurilmalar, ichki CA va laboratoriya qabuli ochiq. [Veb-nazoratlar](LOCAL_API.md#veb-xizmat-nazoratlari)

2026-12-08: TZ 5 va 6-bo‘limlar (LAN-01…09, NET-01…15) paketi. Audit boshida adapter, standart marshrut, scope bo‘linishi va vakolat muddati o‘qiladi (`preflight`), javob bergan manzil tekshirilgandan keyin uning MAC qiymati mahalliy qo‘shnilar jadvalidan bog‘lanadi (tarmoqqa paket yuborilmaydi). Siyosatga `approvedInventory`, `serviceAllowlist` va `segmentation` qo‘shildi; audit faqat faktlarni yozadi, NET-01, NET-07 va NET-09 audit nuqtalarida hamda import paytida nusxaga tatbiq etiladi, siyosat bo‘lmasa `not_checked`, segmentatsiyaning toza natijasi `observed` (pass emas). Oflayn qurilma dalili NET-10, 11, 12, 13 va 15 uchun kengaytirildi. Imzolangan bilim paketi 1.4 sxemasida model yozuvlari (`sysObjectId`, minimal firmware, qo‘llab-quvvatlash sanasi) bilan NET-02 va NET-14 ni baholaydi; yozuv yoki aniq firmware bo‘lmasa noma’lum. Sozlamalarda «Tarmoq siyosati» matn muharriri bor. Bandlar `partial` ga o‘tdi, `implemented` emas: jonli NTP/jurnal/zaxira o‘qish (standart SNMP MIB yo‘q), UDP aniqlash, VLAN a’zoligi, ACL amaldagi ta’siri, import dalilini segmentatsiya siyosatiga bog‘lash, OUI bazasi va real qurilma/lab qabuli ochiq. [Siyosat](LOCAL_API.md#tarmoq-siyosati-tasdiqlangan-inventar-xizmatlar-va-segmentatsiya) · [Hayotiy sikl paketi](OFFLINE_TRUST.md#qurilma-modeli-hayotiy-sikli-net-02-net-14)

## Mahsulot bo‘yicha ochiq qarorlar

- Python 3.14.10 paketining Windows mosligini isbotlash; TZdagi 3.12/3.13 dastlabki tanlovidan farqni yozib borish.
- AES-GCM recordlar bilan ochiq qoladigan SQLite indeks metama’lumotining SEC-05ga muvofiqligi va to‘liq DB shifrlash ehtiyoji.
- Offline WebView2 runtime tarqatish, qo‘llab-quvvatlangan Windows versiyalari va signing manbasi.
- Real pilot scope/vendorlar, tashkilot siyosatlari va rasmiy normativ mapping manbasi.

Bu qarorlar laboratoriya tekshiruvlarini to‘liq mahsulot qabuli deb talqin qilishga asos bermaydi.
