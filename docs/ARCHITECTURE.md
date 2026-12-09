# ARKON 2.0 arxitekturasi

## Ishga tushirish va joylashuv

`run_arkon.py` lokal FastAPI xizmatini yaratadi. Brauzer rejimida Uvicorn faqat `127.0.0.1`ni tinglaydi. Native rejimda NiceGUI/pywebview oynasi bir xil `/dashboard` interfeysini ko‘rsatadi. Dastur audit qilinadigan kompyuterga agent o‘rnatmaydi; ma’lumot mavjud boshqaruv protokollaridan o‘qiladi.

Native oynani yopish audit dvigatelini xavfsiz to‘xtatish va checkpointni saqlash jarayonini boshlaydi. Faqat browser tab yopilsa, ishga tushirilgan lokal xizmat ishlashda davom etishi mumkin; uni terminalda Ctrl+C bilan to‘xtating. Ilova qayta ochilganda yarim audit avtomatik skan qilmaydi: `interrupted` dalil sifatida tiklanadi.

## Qatlamlar

| Qatlam | Modul | Chegara |
|---|---|---|
| UI | `src/desktop-runtime.js` | Faqat lokal API, haqiqiy raqamlar, rollarga mos amallar |
| Transport | `security.py`, `api.py` | Loopback, Host/Origin, CSRF, sessiya, RBAC, hajm chegaralari |
| Mahalliy tarmoq taklifi | `local_networks.py` | Faqat OS interfeys jadvali, tarmoqqa paket yo‘q; natija taklif, dalil emas; `maxHosts`dan katta blok taklif qilinmaydi |
| Scope | `scope.py` | Aniq IP/CIDR/oraliq, exclusions, bounded expansion, DNS pinning |
| Dvigatel | `engine.py` | Bir aktiv audit; cheklangan workerlar; pauza/stop; expiry; checkpoint |
| Collector | `network.py`, `collectors.py`, `snmp.py`, `onvif.py`, `onvif_extended.py`, `onvif_services.py` | Read-only, belgilangan IP, ishonchli TLS/SSH, bounded response |
| Platforma nazoratlari | `collectors.py`dagi Windows qoidalari, `linux_controls.py`, `ad_policy.py` | Mavjud CIM, SSH va LDAPS dalillaridan natija chiqarish |
| Windows nazoratlari | `windows_extended.py`, `windows_time.py`, `windows_controls.py`, `windows_knowledge.py`, `windows_policy.py`, `windows_configuration.py` | WIN-02, 03, 04, 06, 09, 11, 12, 13, 15, 17: ikkinchi, faqat o‘qish skripti (`StdRegProv` ruxsat etilgan kalitlari, `Win32_Group`/`Win32_GroupUser`, ulashuv deskriptori, Security Center) saqlangan dalilni beradi; `windows_controls` ulanish ochmasdan undan SHA-256 bilan bog‘langan hosila natija (`windows_control_analysis`) chiqaradi. Sana, katalog va mahsulot nomlari faqat imzolangan 1.5 paketdan (`knowledge_catalog.py`); WIN-05 dastur CVE nomzodlari `engine.py` ichida. Tashkilot siyosati (`windowsPolicy`) va lokal parol siyosati importi `analysis.enrich` ichida nusxaga tatbiq etiladi, jonli natija o‘zgarmaydi |
| Windows xavfsizlik sozlamalari | `windows_hardening_scripts.py`, `windows_hardening_read.py`, `windows_hardening.py`, `windows_hardening_policy.py`, `windows_import_evidence.py`, `windows_knowledge.py` (`windows-service`) | WIN-18…33: uchinchi (reyestr, `Win32_StartupCommand`, Security jurnali hajmi, NetBIOS, soya nusxalar) va to‘rtinchi (`MSFT_ScheduledTask`, BitLocker usuli, TPM, Device Guard, `RSOP_GPO`, soat) faqat o‘qish skriptlari. Reyestr jadvali allow-list: boshqa kalit o‘qilmaydi; metodlardan faqat uchta getter. `windows_hardening` ulanish ochmasdan saqlangan dalildan SHA-256 bilan bog‘langan hosila natija chiqaradi; tashkilotga bog‘liq xulosalar (`windows_hardening_policy`) o‘qish nusxasida tatbiq etiladi, saqlangan dalil va jonli snapshot o‘zgarmaydi. Oflayn `gpresult /x`, `auditpol /backup`, LAPS atributi va zaxira dalili `windows_import_evidence` orqali import qilinadi (DOCTYPE/ENTITY rad etiladi, bo‘lim yuqori darajasidagi parolga o‘xshash kalit butun bo‘limni rad etadi; yaroqsiz LAPS vaqt maydoni bo‘limni `not_checked` qiladi, muddat va dalil vaqti bo‘lmasa `pass` berilmaydi). Bo‘sh xizmatlar, avtoyuklama yoki vazifalar ro‘yxati hech qachon `pass` bermaydi. Uchinchi va to‘rtinchi o‘tish bajarilmasa, birinchi ikki o‘tish natijasi saqlanadi, tegishli nazoratlar shu o‘tishning o‘z natijasi bilan qoladi, modul holati `limited` bo‘ladi. |
| Linux nazoratlari | `linux_commands.py`, `linux_read.py`, `linux_system.py`, `linux_access.py`, `linux_hardening.py`, `linux_analysis.py`, `linux_policy.py`, `linux_configuration.py` | LNX-01…20: `collectors.py` dagi SSH kollektori `linux_commands.SSH_COMMANDS` jadvalidagi doimiy, faqat o‘qiydigan buyruqlarni bajaradi (har biri alohida `LIN-*` tekshiruvi; chiqish chegaralangan, kesilgani noma’lum; chiqish kodi 64 yo‘q, 77 ruxsat rad etilgan). `linux_analysis.linux_checks` (`engine.py` dan `_linux_controls` orqali) ulanish ochmasdan saqlangan dalildan SHA-256 bilan bog‘langan 20 ta hosila natija (`linux_control_analysis`) chiqaradi; ular faqat bitta kuzatilgan `LIN-CONNECT` bo‘lganda hosil bo‘ladi. Tahlil `linux_system` (LNX-01…05, 15, 19), `linux_access` (LNX-06…08, 13) va `linux_hardening` (LNX-09…12, 14, 16…18, 20) modullarida; `linux_read` umumiy o‘qish va parserlarni beradi. LNX-03 va 05 faqat imzolangan oflayn tuzatma yozuvlaridan (`knowledge_catalog.py`, `KNOWLEDGE-MATCH` va qurilma `advisories`) `tentative` yoki `observed` beradi, hech qachon `pass`. Tashkilot siyosati (`linuxPolicy`, `linux_policy.py`) `analysis.enrich` ichida nusxaga tatbiq etiladi, dalil xeshi tekshiriladi va jonli snapshot o‘zgarmaydi; oflayn `linux` bo‘limidagi AppArmor va `backup` (LNX-18) dalili `linux_configuration.py` orqali `configuration_evidence.py` ga ulanadi |
| Veb nazoratlari | `web_http.py`, `tls_versions.py`, `web_controls.py`, `web_policy.py` | `network.inspect_host` o‘qigan HEAD javobi, TLS qo‘l siqishi va protokol matritsasidan WEB-01…12 natijasi; modul o‘zi ulanish ochmaydi, siyosat `analysis.enrich` ichida nusxaga tatbiq etiladi |
| Tarmoq siyosati | `network_policy.py`, `neighbor_correlation.py`, `preflight.py` | Audit faqat faktlarni (manzil, qo‘shnilar jadvalidan MAC, ochiq portlar) yozadi; NET-01, NET-07, NET-09 siyosati `analysis.enrich` ichida nusxaga tatbiq etiladi. Tayyorgarlik faqat mahalliy jadvallarni o‘qiydi |
| Qurilma nazoratlari | `network_device_controls.py`, `device_lifecycle.py` | NET-10…13 va 15 oflayn konfiguratsiya dalilidan; NET-02 va NET-14 imzolangan 1.4 paketdagi model yozuvidan (`knowledge_catalog.py`) va SNMPv3 `sysDescr` dan |
| Kamera va NVR nazoratlari | `camera_identity.py`, `camera_controls.py`, `camera_lifecycle.py`, `camera_links.py`, `camera_configuration.py` | CAM-01…23: faqat saqlangan ONVIF dalili (`onvif_extended.py`) va veb/TLS tekshiruvlaridan nazorat chiqaradi, ulanish ochmaydi. Qurilma turi qurilmaning o‘z e’lonidan; CAM-04/21 imzolangan 1.4 paketdan; CAM-08/10/12 qurilmalararo bog‘lanish `analysis.enrich` nusxasida; CAM-16/18/23 va boshqalar oflayn konfiguratsiya dalilidan. Noma’lum, takrorlangan yoki buzilgan dalil `pass` bo‘lmaydi |
| Printer va IT IoT nazoratlari | `snmp_device_mibs.py`, `device_snmp.py`, `device_controls.py`, `printer_controls.py`, `iot_controls.py`, `device_policy_links.py`, `printer_configuration.py` | PRN-01…13 va IOT-01…10: SNMPv3 standart MIBlar (`deviceProfile: printer-iot` hisobi bilan, faqat o‘qish, so‘rov soni chegaralangan) va mavjud TCP/HTTP/TLS tekshiruvlaridan nazorat chiqaradi; nazorat modullari ulanish ochmaydi. Rol (printer yoki IT IoT/UPS) faqat qurilmaning o‘z e’lonidan. PRN-04/IOT-03 imzolangan bilimdan faqat nomzod; PRN-09/10 va IOT-08/09 `analysis.enrich` nusxasida NET-09, NET-07, NET-01 natijasining aksi; sozlama dalili (`printer`/`iot` bo‘limlari) oflayn. Noma’lum, kesilgan, takrorlangan yoki ruxsat berilmagan dalil `pass` bo‘lmaydi; chop etish ma’lumoti yuborilmaydi va hujjatlar o‘qilmaydi |
| Tahlil | `analysis.py` | CVSSdan alohida deterministik risk, qamrov, compliance, konservativ taqqoslash |
| Saqlash | `storage.py` | AES-GCM recordlar, DPAPI, immutable evidence, workflow, audit chain |
| Hisobot/import | `reports.py`, `imports.py` | Haqiqiy formatlar, provenance, xavfsiz parser/escaping |
| Oflayn ishonch | `knowledge.py`, `tools/offline_admin.py` | Ed25519, schema/app compatibility, hash, antirollback, license binding |

## Tarmoqqa qanday kiriladi

IP doirasi hostlarni belgilaydi. TCP ulanishi faqat xizmat borligini ko‘rsatadi. Ichki OS/domen sozlamalari uchun administrator Sozlamalar → Hisoblar orqali alohida scopega bog‘langan hisob qo‘shadi va auditda shu hisobni tanlaydi.

| Obyekt | Talab | Olinadigan dalil chegarasi |
|---|---|---|
| Windows | Audit host Windows, PowerShell/CIM, oldindan sozlangan WinRM HTTPS, ruxsatli hisob | OS/build va registry revizyasi, hotfix inventari, Defender, firewall, SMB, BitLocker, o‘rnatilgan dasturlar (`Uninstall` reyestri), lokal administratorlar, hisoblar va oxirgi kirish, ulashuv ruxsatlari, antivirus/EDR holati, RDP sozlamalari; faqat o‘qish, parol xeshi va tiklash kalitlari olinmaydi |
| Linux | SSH, tekshirilgan known_hosts, ruxsatli user/parol yoki private key | Distro/kernel, paketlar, xizmatlar, SSH/NTP/SELinux dalillari; sudo eskalatsiyasi yo‘q |
| AD | LDAPS, ishonchli sertifikat, scope ichidagi DC, ruxsatli hisob | RootDSE/parol siyosati; Domain Admin yoki delegated advanced opt-in bilan bounded katalog metadata |
| Network/printer | SNMPv3 authPriv, SHA-2/AES, scopega tegishli user/kalitlar | System va interface metadata; to‘liq VLAN/firmware/policy auditi emas. Printer/IoT profili (`deviceProfile: printer-iot`) qo‘shimcha standart MIB jadvallarini o‘qiydi: [LOCAL_API.md](LOCAL_API.md#printer-va-it-iot-nazoratlari) |
| Kamera/NVR | ONVIF HTTPS, tasdiqlangan cert, ruxsatli hisob | Device/time/protocol/NTP/capabilities, xizmatlar, foydalanuvchi nomlari va darajalari, DDNS, video manbalar, profillar, oqim manzillari, yozuv xulosasi/ishlari va qabul qilgichlar; video/audio/PTZ, yozuv mazmuni, jurnal va zaxira nusxasi olinmaydi |

Veb-xizmatlar (WEB-01…12) uchun audit belgilangan veb-portga bitta `HEAD /` so‘rovi yuboradi: oddiy HTTP portda to‘g‘ridan-to‘g‘ri, HTTPS portda esa faqat sertifikat audit kompyuterida tekshiruvdan o‘tgan bo‘lsa. Ishonchsiz (masalan, o‘z-o‘zidan imzolangan) sertifikatli xizmatdan faqat ochiq sertifikat o‘qiladi, HTTP so‘rovi yuborilmaydi va sarlavha, cookie, banner nazoratlari `not_checked` bo‘lib qoladi. Har bir HTTPS portda SSLv2, SSLv3, TLS 1.0, 1.1, 1.2 va 1.3 uchun bittadan qo‘l siqish bajariladi; eski versiyalar qo‘lda tuzilgan ClientHello bilan sinaladi, shuning uchun natija audit kompyuteridagi OpenSSL imkoniyatiga bog‘liq emas va ilova ma’lumoti yuborilmaydi. Sinab bo‘lmagan, noaniq yoki to‘xtatilgan versiya hech qachon rad etilgan deb hisoblanmaydi. Ogohlantirishsiz yopilgan ulanish rad etish deb hisoblanadi, lekin `silent` deb belgilanib, natija sababida aytiladi. Yo‘naltirish manzili faqat dalil sifatida saqlanadi, unga ergashilmaydi; cookie qiymati va autentifikatsiya nonce‘lari saqlanmaydi.

Hisob yo‘q yoki huquq yetishmasa audit boshqa host/modullarda davom etadi. Domain Admin endpointlarga uzatilmaydi. Portlarni ochish, WinRMni yoqish, TrustedHostsni o‘zgartirish, sertifikat tekshiruvini o‘chirish va qurilma konfiguratsiyasini yozish dastur tomonidan bajarilmaydi.

## Sessiya va sirlar

Random sessiya tokeni HTTPOnly, SameSite=Strict cookie; mutatsiyalar uchun alohida CSRF token. Session idle: 30 daqiqa (sozlanadi), absolute lifetime: 8 soat. Oddiy GET polling idle vaqtni yangilamaydi; haqiqiy foydalanuvchi klaviatura/pointer faolligi 60 soniyadan tez bo‘lmagan POST heartbeat yuboradi. Password/role o‘zgarishi va restore mavjud sessiyalarni bekor qiladi.

Parollar Argon2id (64 MiB, 3 iteration, 4 lane). JSON recordlar AES-256-GCM bilan shifrlanadi; record identity authenticated additional data ichida. Windows master key user-scoped DPAPI bilan o‘raladi. Linux key fayli owner-only 0600, directory 0700; bu OS key store bilan teng deb da’vo qilinmaydi. SQLite schema, record ID va indeks metama’lumoti ochiq qoladi.

Secretlar faqat tanlangan collector xotirasiga beriladi. Snapshot, log va export ularga ega emas. WinRM credentiallari subprocess argumenti emas, stdin orqali uzatiladi. SSH host key avtomatik qabul qilinmaydi. ONVIF/SNMP javoblari hajm va operatsiya soni bilan chegaralangan.

## Natija holatlari

`observed` — o‘lchov bor, xavfsizlik bo‘yicha pass emas. `pass` — shu aniq nazoratning daliliy ijobiy natijasi. `finding` — dalilli nomuvofiqlik. `tentative` — tasdiqlash kerak. `not_checked`, `permission_denied`, `error`, `unreachable` — noma’lum. `not_applicable` — denominatorga kirmaydi.

Auditning 100% tugashi xavfsizlik qamrovi 100% ekanini bildirmaydi. Check coverage: bajarilgan kuzatuv/nazoratlar / applicable rejalashtirilgan nazoratlar. Compliance: pass / natijasi ma’lum pass+finding. Yetarli denominator bo‘lmasa `null`/«—». Normativ requirementning barcha kerakli check IDlari va targetlari bo‘lmasa compliant bo‘lmaydi. Tasdiqlangan nomuvofiqlik qolgan coverage noma’lum bo‘lsa ham yashirilmaydi.

Windows BitLocker himoyasi ijobiy bo‘lishi uchun himoya faol va shifrlash tugallangan bo‘lishi kerak. Linux SSH qoidalari umumiy konfiguratsiyani, SELinux qoidasi tizim rejimini, vaqt nazorati esa kuzatilgan paytdagi sinxronizatsiyani baholaydi. Domenning asosiy AD siyosatidagi minimal uzunlik, parollar tarixi, muddat va bloklash qiymatlari kuzatuv sifatida beriladi. Domen siyosati dalili hisobga tatbiq etilgan maxsus siyosatdan alohida ko‘rsatiladi.

Yakunlangan audit o‘zgarmas. Mas’ul, status, risk acceptance va izoh `workflow` sifatida alohida tarixda saqlanadi. Bir finding keyingi auditda ko‘rinmasa avtomatik yopilmaydi; aynan o‘sha aktiv/xizmat/topilmani bartaraf etgan dalil talab etiladi. IP mustaqil jismoniy identifikator emas: dalil yetishmasa provisional identity saqlanadi, noaniq merge qilinmaydi.

## Backup va ishonch

Parol bilan portable backup: users, vault, settings/license, runs, workflows, audit log va o‘rnatilgan signed knowledge paketi. Restore appning o‘zidagi trusted public key bilan knowledge imzosini tekshiradi; backupdagi kalitga ishonmaydi. DB tranzaksiyasi va knowledge fayli durable authenticated recovery journal orqali bog‘lanadi; yarim restore startupda rollback/recovery qiladi.

Start, restore, knowledge install va retention bir exclusive lock bilan boshqariladi. Restore lock ichida sessiyalarni bekor qiladi; oldin autentifikatsiyadan o‘tib kutayotgan start lockni olgach sessiyani qayta tekshiradi. Engine terminal checkpoint yoki qolgan workerlar tugamaguncha busy hisoblanadi.

Audit log keyed hash chain bilan o‘zgarishni aniqlaydi. Tashqi ishonchli checkpoint bo‘lmasa logning oxirini o‘chirishni to‘liq isbotlab bo‘lmaydi. SHA-256 export xeshi elektron imzo emas.

## Paketlash va manbalar

Runtime UI resurslari lokal. Source ZIP Pythonni o‘z ichiga olmaydi; Windows portable ZIP rasmiy embedded Python va Windows wheel resurslarini o‘z ichiga oladi. Windows native execution, code signing va installer sinovi bu muhitda bajarilmagan.

Tekshirilgan primary hujjatlar: [NiceGUI configuration/deployment](https://nicegui.io/documentation/section_configuration_deployment), [Python Windows embedding](https://docs.python.org/3.14/using/windows.html), [Python 3.14.10 release/hash](https://www.python.org/downloads/release/python-31410/), [WebView2 distribution](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution), [Microsoft Get-CimInstance](https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance), [Paramiko client](https://docs.paramiko.org/en/stable/api/client.html), [ldap3 TLS](https://ldap3.readthedocs.io/en/latest/ssltls.html), [PySNMP](https://docs.lextudio.com/pysnmp/), [ONVIF specifications](https://www.onvif.org/profiles/specifications/).
