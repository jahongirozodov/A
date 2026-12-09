# TZ v1.2 bilan bog‘lanish va qabul chegaralari

**2.0 build — ishlaydigan laboratoriya mahsuloti.** [Katalog](check-catalog.json) TZ v1.2 jadvallaridagi 316 ta talab kodi va sarlavhasini qamrab oladi. Dastlabki 304 bandli katalogga `CON-01…CON-12` qo‘shildi, `CAM-03` va `LAN-05` sarlavhalari asl matnga moslandi. `implementation` kod va sinov dalillari holatini ko‘rsatadi. Barcha bandlarda `validated=false`, chunki tegishli real muhitdagi qabul sinovlari hali yakunlanmagan. Sinov dalillari [VALIDATION.md](VALIDATION.md) faylida.

Katalogni loyiha ildizidan asl DOCXga qarshi tekshirish buyrug‘i quyidagicha.

```powershell
& ..\portable\runtime\python.exe -B -X utf8 scripts/check_requirements.py --source-docx '..\inputs\ARKON_Desktop_Texnik_topshiriq_v1.2.docx'
```

## Yetkazilgan ish oqimi

Mahalliy hisob → scope/ruxsat → real audit → pause/resume/stop → shifrlangan checkpoint → tarix/inventar/finding → export → backup/restore amallari ulangan. Dastur faqat rasm, kliklanadigan maket yoki mock API emas. Shu bilan birga barcha turdagi uskunalarda barcha katalog nazoratlari bajariladi deb aytilmaydi.

| TZ yo‘nalishi | Koddagi imkoniyat | Qolgan / tasdiqlanmagan |
|---|---|---|
| CON-01…12 | Agent o‘rnatmasdan ishlash, qamrovga bog‘langan shifrlangan hisoblar, WinRM/CIM/SSH va AD orqali cheklangan o‘qish, ulanish xatosidan keyin auditni davom ettirish | Real WinRM, SSH, domenli va domensiz muhitlarda qabul sinovlari, hisob vakolatlarini to‘liq baholash. Imzolangan dalil eksporti bilan ixtiyoriy Local Collector keyingi versiya uchun. |
| LAN-01…09 | IP/CIDR/range/explicit IPv6, hostname pinning, exclusions, TCP, jonli natija, import, tarix; audit boshida tayyorgarlik (adapter, marshrut, hostname, vakolat), mahalliy qo‘shnilar jadvalidan MAC | DHCP/router vendor inventari, OUI ishlab chiqaruvchi bazasi, Windows marshrut jadvali, keng UDP discovery; 95% real-lab discovery qabul mezoni |
| NET-01…15 | Xizmat/TLS dalillari, SNMPv3 tizim va interfeyslar, modelga bog‘langan statik VLAN va LLDP/CDP jadvallari, RESTCONF orqali IETF ACL dalillari, oflayn konfiguratsiya (shu jumladan NTP, jurnal, zaxira, boshqaruv tarmog‘i, kirish siyosati); tashkilot siyosati: tasdiqlangan inventar (NET-01), ruxsat etilgan xizmatlar (NET-07), segmentatsiya zonalari (NET-09); imzolangan 1.4 paketdagi model yozuvi bo‘yicha firmware va qo‘llab-quvvatlash (NET-02, 14). Hammasi `partial` | Real qurilmada NTP/jurnal/zaxira/kirish holatini jonli o‘qish (standart SNMP MIB yo‘q), UDP xizmatlari, VLAN a’zoligi va ACL amaldagi ta’siri, import ACL/VLAN dalilini segmentatsiya siyosatiga bog‘lash, haqiqiy emitent lifecycle ma’lumoti, fizik xarita |
| AD-001…044 | RootDSE funksional darajalari, tekshirilgan LDAPS ulanishi, asosiy domen siyosati va oflayn maxsus parol siyosati ta’riflari | Hisobga tatbiq etilgan maxsus siyosat, GPO, LDAP imzolash talabi va laboratoriya mosligi |
| WIN-01…33 | CIM OS/build/hotfix, Defender, firewall, SMB, BitLocker va oflayn UAC hamda Secure Boot nazoratlari | Keng Windows katalogi, yangilanishlar tatbiqi, jonli UAC, firmware va WinRM qabuli |
| LNX-01…20 | Distro, kernel, paket va xizmatlar dalillari. SSH, NTP, SELinux va oflayn AppArmor nazoratlari | SSH Match konteksti, jonli AppArmor, qolgan katalog va distributivlararo qabul sinovi |
| CAM-01…23 | Tekshirilgan ONVIF HTTPS orqali faqat o‘qish: qurilma, xizmatlar, vaqt/NTP, protokollar, foydalanuvchi nomlari va darajalari, DDNS, video manbalar, profillar, oqim manzillari, yozuv xulosasi va ishlari, qabul qilgichlar va ularning holati. Kamera/NVR turi qurilmaning o‘z ma’lumotidan; 23 ta nazorat uchun `CAM-*` natija (`camera_control_analysis`); CAM-05 firmware CVE nomzodlari va CAM-04/21 uchun imzolangan 1.4 paketdagi ONVIF model yozuvi; NVR-kamera bog‘lanishi, uzilgan kamera va segmentatsiya (CAM-08, 10, 12); tashkilot mezonlari (`cameraRetentionMinDays`, `cameraAdminAccountsMax`); oflayn `recorder` va `camera` dalili (kanal, yozuv, disk, saqlash muddati, hisoblar, jurnal, zaxira, NTP, bulut/P2P) va `nvr` saqlash sozlamasi. Hammasi `partial` | Hikvision/Dahua vendor API, SNMPv3 va konfiguratsiya eksporti; haqiqiy kamera/NVR modellarida ONVIF moslik matritsasi; ONVIF ko‘rsatmaydigan jonli holatlar (disk sog‘lig‘i, jurnal, zaxira, bulut/P2P, zavod paroli) — faqat oflayn dalil, parol sinalmaydi; NVR kartasi uchun band/aloqasiz/noma’lum kanallar va ichki PoE/analog kameralar; RTSPS va boshqa TLS portlar sertifikati; haqiqiy emitent lifecycle va firmware CVE ma’lumoti; real qurilma va laboratoriya qabuli |
| PRN/IOT | Umumiy xizmat/TLS/SNMP dalillari, oflayn printer ishlarini saqlash va IoT bulut xizmati sozlamasi | To‘liq Printer MIB, hujjat saqlanishining amaldagi holati, IoT vendor katalogi |
| WEB-01…12 | Veb-portlarda HEAD (HTTP va ishonchli sertifikatli HTTPS), SSLv2–TLS 1.3 protokol matritsasi, sertifikat muddati, kaliti va imzosi, kontekstli HTTP xavfsizlik sarlavhalari, cookie atributlari, banner va boshqaruv belgilari, shifrlanmagan HTTP, tashkilot siyosati (`webAccess`, `forbiddenSoftware`, sertifikat va HSTS muddati), `web-banner` CVE nomzodlari. `implemented`: WEB-03, 04, 06 | Ishonchsiz (o‘z-o‘zidan imzolangan) HTTPS xizmatda sarlavha va cookie o‘qilmaydi; aniq veb-port ro‘yxatidan tashqarida aniqlash; GET, forma va kirishdan keyingi tekshiruv; boshqaruv interfeysining boshqa tarmoqlardan ochiqligi; ishlab chiqaruvchi qo‘llab-quvvatlash muddatlari bazasi; veb-mahsulotlar uchun imzolangan CVE ma’lumoti; real qurilma, ichki CA va laboratoriya qabuli |
| VUL-01…20 | Imzolangan oflayn baza, NVD va MSRC yig‘ish, CPE shartlari, Debian, Ubuntu va RPM tuzatish chegaralari, Windows UBR bilan MSRC tuzatish buildi, aniq versiya va oraliqlar, nomzod dalili va paket xeshi | Ubuntu va RPM vendor ma’lumotlarini rasmiy manbadan yig‘ish, real WinRM orqali UBR o‘qilishini tasdiqlash, modul oqimlari va boshqa vendor versiya tartiblari, KEV/EPSS integratsiyasi, Nuclei/V2 va to‘liq uz/ru tavsiyalar |
| Risk | Deterministik matritsa, CVSS alohida, criticality parametri, sabab/priority/deadline, acceptance tarix | Barcha biznes/segmentatsiya/himoya signallarini dalillar bilan avtomatik yig‘ish va pilot kalibrlash |
| Settings/RBAC | Admin/auditor/viewer, vault, policy va normative JSON muharriri, user lifecycle, backup, log, retention | Vizual policy/report constructorning to‘liq UXsi, har bir siyosat parametrini barcha collectorlar bilan bog‘lash |
| Reports | 8 format, 6 maqsad, coverage/limitations, hashlar, workflow, taqqoslash | To‘liq ruscha tarjima, rasmiy normativ ekspert mapping, elektron imzo/report approval jarayoni |
| Security | Argon2id, encrypted records/vault/backup, DPAPI kodi, localhost/RBAC/CSRF, signed KB/license | Code-signed installer, signed executable/software updater, tashqi log checkpoint, mustaqil audit, third-party supply-chain/legal acceptance |
| Packaging | Windows x64 portable runtime va launcher, build/installer skriptlari | Native Windows smoke, clean VM offline install/uninstall/update/rollback; code signing cert |
| Performance | Worker/request/response bounds, cancellation va checkpoint | 250/1000/5000 aktiv, 24 soat barqarorlik, 500ms UI va kelishilgan pilot SLA o‘lchovi |

## Tayyor natija deb olinmaydigan narsalar

- Katalogda talab nomi borligi uning implementatsiyasini bildirmaydi.
- Port, banner yoki versiya orqali OS/tur/CVE uydirilmaydi.
- Namuna va tashqi import real audit bilan tasdiqlangan dalil deb ko‘rsatilmaydi.
- Scope tashqarisidagi redirect, ONVIF XAddr, LDAP referral yoki topilgan yangi subnet avtomatik auditga qo‘shilmaydi.
- Domain Admin flag mavjudligi vakolat olindi yoki barcha AD nazoratlari bajarildi degani emas.
- Bir nazorat pass bo‘lsa boshqa noma’lum bandlar passga aylanmaydi.
- Imzosiz yoki ishonch kaliti berilmagan paket faollashtirilmaydi.

## To‘liq qabul uchun tashqi kirishlar

Toza Windows 11 x64, WinRM endpointlar, ruxsatli AD lab, SSH test hostlari, kamida bitta real SNMPv3 qurilma va ONVIF/NVR modeli, kelishilgan vendor ro‘yxati, tashkilot siyosatlari, haqiqiy knowledge manbalari/ishonch kalitlari, signing sertifikati va pilot mezonlari kerak. Bu resurslar ushbu ish joyida mavjud emas; ularning sinovi o‘tkazilgani haqida da’vo qilinmagan. Mavjud backend/UI/portable manbasi ushbu qabul ishlarini davom ettirishga tayyor asosni beradi.
