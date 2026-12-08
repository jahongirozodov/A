# Lokal API 2.0

Base URL faqat `http://127.0.0.1:<local-port>`. CORS yo‘q. Host/Origin/Fetch Metadata tekshiriladi. Har mutatsiya uchun session cookie va bootstrapdan olingan `X-CSRF-Token` kerak. Login/setup ham anonymous-session CSRF bilan ishlaydi. Boshqa originlardan so‘rovga ruxsat berish uchun bu himoyani o‘chirmang.

## Yagona audit

```json
{
  "scope": "192.168.10.0/24",
  "exclusions": ["192.168.10.1"],
  "ports": [22, 80, 443, 445, 3389, 5986],
  "timeoutMs": 1500,
  "concurrency": 16,
  "maxHosts": 4096,
  "credentialIds": [],
  "authorization": {"confirmed": true, "expiresAt": "<operatorning kelajakdagi ISO vaqti>"}
}
```

Bu namuna avtomatik ishga tushmaydi. Haqiqiy ruxsatli doira va kelajakdagi timezone-aware expiry operator tomonidan kiritiladi. `POST /api/audits` snapshot qaytaradi, `GET /api/audits/{id}` jonli yoki saqlangan dalil, `POST .../control` action=`pause|resume|stop`.

Snapshot: `schemaVersion`, `auditId`, `source`, `demo`, `startedAt`, `finishedAt`, `scope`, `coverage`, `devices`, `findings`, `events`, `modules`, `partial`, `complete`, `resultStatus`, `checkMetrics`, `risk`, `compliance`, `snapshotIntegrity`, `findingWorkflow`. `source=network` real collector, `source=import` tashqi dalil. Haqiqiy API demo snapshot yaratmaydi.

## Endpointlar va vakolat

| Endpoint | Amal | Vakolat |
|---|---|---|
| `/api/bootstrap` | Lokal capability, auth holati, CSRF | Anonymous |
| `/api/setup`, `/api/login` | Birinchi admin / kirish | Anonymous + CSRF |
| `/api/logout`, `/api/password`, `/api/activity` | Chiqish, parol, haqiqiy faollik | Auth + CSRF |
| `/api/audits` GET | Tarix | Barcha hisoblar |
| `/api/network/local` GET | Shu kompyuterning o‘z IPv4 interfeyslari asosida doira taklifi (quyiga qarang) | Admin, auditor |
| `/api/audits` POST, `/{id}/control` | Yangi audit / boshqarish | Admin, auditor |
| `/api/inventory`, `/api/findings` | Dalillar | Barcha hisoblar |
| `/api/audits/{id}/findings/{findingId}` PATCH | Workflow | Admin, auditor; risk acceptance faqat admin |
| `/api/audits/{id}/report` | `format`, `type`, `compareId` | Barcha hisoblar |
| `/api/compare?older=...&newer=...` | Konservativ taqqoslash | Barcha hisoblar |
| `/api/vault` GET | Faqat redacted metadata | Admin, auditor |
| `/api/vault` POST/DELETE | Scoped sirlar | Admin |
| `/api/users` GET/POST/PATCH | Hisoblar | Admin |
| `/api/settings`, `/api/policy`, `/api/compliance` | GET / PUT | GET auth; PUT admin |
| `/api/import` | JSON/CSV/XLSX/XML/TXT | Admin, auditor |
| `/api/backup`, `/api/restore`, `/api/retention/prune` | Saqlash boshqaruvi | Admin |
| `/api/knowledge`, `/api/license` | Holat / signed import | GET auth; POST admin |
| `/api/license/request` | `.arkreq` | Admin |
| `/api/logs` | Audit chain | Admin; auditor o‘z cheklangan amallari |
| `/api/catalog` | TZ implementatsiya holati | Auth |

Oddiy importlar32 MiB, restore128 MiB. `filename` faqat basename, `contentBase64` valid base64. XML entity/DTD, archive traversal va unsupported formats rad etiladi.

### Mahalliy tarmoqni taklif sifatida aniqlash

`GET /api/network/local` faqat shu kompyuterning OS bergan interfeys jadvalini o‘qiydi (`psutil`, administrator huquqisiz; Windows va Linux). Hech qanday paket yuborilmaydi, tashqi xizmatga murojaat qilinmaydi, audit boshlanmaydi va natija saqlanmaydi. Ko‘ruvchi roli 403, sessiyasiz 401 oladi.

Javob: `{items, maxHosts, available, message}`. Har bir element: `interface`, `address`, `cidr`, `prefix`, `hostCount`, `tooLarge`, `scope`, `scopeHostCount`, `virtual`, `preferred`.

- Loopback, link-local 169.254/16, ochiq (private bo‘lmagan), multicast, o‘chiq interfeys va yagona manzil (/32) chiqarib tashlanadi.
- Tarmoq maskasi nuqtali va uzluksiz bo‘lishi kerak; boshqa yozuvlar o‘tkazib yuboriladi. Bir tarmoqdagi bir nechta interfeysdan virtual bo‘lmagani ko‘rsatiladi.
- Virtual, VPN va konteyner adapterlari oxirida keladi va hech qachon `preferred` bo‘lmaydi. `preferred` faqat bitta aniq, chegaraga sig‘adigan tarmoq bo‘lganda qo‘yiladi.
- Tarmoq `maxHosts` sozlamasidan katta bo‘lsa `tooLarge: true`; `scope` esa kompyuter atrofidagi toraytirilgan blok (/24 yoki kichikroq), sig‘ishi mumkin bo‘lmasa `null`.
- Interfeys jadvalini har qanday sababdan o‘qib bo‘lmasa `available: false` va qisqa uzbekcha izoh bilan bo‘sh ro‘yxat qaytadi; audit dialogi avvalgidek qo‘lda ishlaydi.
- Taklif dalil emas. Doirani foydalanuvchi tasdiqlaydi va audit tasdiqlash katagi hamda mavjud scope/istisno tekshiruvlaridan o‘tadi.

### Windows qo‘shnilar keshidan inventar

`POST /api/import` UTF-8 CSV faylidagi `IPAddress` va `LinkLayerAddress` ustunlari orqali Windows qo‘shnilar keshini taniydi. `State` va `InterfaceIndex` ustunlari ixtiyoriy. Operator avvaldan mavjud eksportni «Qurilmalar → Qurilmalarni import qilish» orqali yuklaydi. CSV’ni tayyorlash uchun Windows mahalliy qo‘shnilar keshini faylga saqlash mumkin. [Microsoft Get-NetNeighbor qo‘llanmasi](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netneighbor)

```powershell
Get-NetNeighbor |
  Select-Object IPAddress, LinkLayerAddress, State, InterfaceIndex |
  Export-Csv -LiteralPath .\neighbors.csv -NoTypeInformation -Encoding utf8
```

`scope` maydoniga IP, CIDR yoki IP oralig‘i berilsa, faqat doiraga kirgan qatorlar qabul qilinadi. Bu format yaroqli unicast MAC manzilini talab qiladi. Interfeysga bog‘langan IPv6 link-local manzillar hozircha qator xatosi bilan chiqariladi. `provenance.format=windows_neighbor_csv` bo‘lgan yozuvda fayl nomi, SHA-256 xeshi, qator raqami, mavjud bo‘lsa kesh holati va interfeys indeksi saqlanadi. Bir IP/MAC juftligining ilk 32 qatori `observations` tarkibida alohida saqlanadi. Ko‘proq qator bo‘lsa, `observationsTruncated=true` belgilanadi. `coverage.planned` noyob IP manzillarini, `coverage.discovered` esa qabul qilingan kuzatuv yozuvlarini sanaydi.

`GET /api/inventory` bir xil IP/MAC dalilini bitta yozuv tarixiga bog‘laydi, turli MAC manzillarini alohida qaytaradi. `identityBasis=ip_only` MACsiz vaqtinchalik yozuvni anglatadi. MAC boshqa IPda uchrasa, jismoniy qurilmalar avtomatik birlashtirilmaydi. `lastSeen` importning saqlangan vaqtini ko‘rsatadi. Kesh dalili oldingi «Yo‘qolgan» holatini saqlaydi. «Qayta paydo bo‘lgan» holatini keyingi ijobiy tarmoq kuzatuvi belgilaydi. Taqqoslash hisobotlari qurilma dalilidagi MAC manzilini ham hisobga oladi. Eski audit snapshotlari va ularning xeshlari asl holida qoladi.

### Inventarni avtomatik yangilash

Windowsda **Qurilmalar → Qurilmalarni aniqlash** oynasida IP, CIDR yoki IP oralig‘ini kiriting. «Hozir aniqlash» bitta o‘qishni bajaradi. «Avtomatik yangilashni boshlash» avval darhol, keyin har 60 soniyada yangilaydi. Yangilashni sahifada to‘xtatish mumkin. Sahifadan chiqish va sessiyaning tugashi ham yangilashni to‘xtatadi.

`POST /api/inventory/discover` admin yoki auditor sessiyasini, CSRF tokenini va `{ "scope": "192.0.2.0/24" }` shaklidagi raqamli doirani talab qiladi. Javob `{auditId, observed, ignored, duplicates, saved}`. `observed` noyob IP/MAC juftliklari soni, `ignored` filtrdan o‘tmagan yozuvlar soni, `duplicates` bir juftlikning qo‘shimcha qatorlari soni. Bo‘sh natijada `auditId=null`. Xuddi shu qurilmalar va interfeyslar qayta kuzatilsa, avvalgi `auditId` va `saved=false` qaytadi. Avtomatik so‘rov sessiya muddatini uzaytirmaydi.

Windows IP Helper qo‘shnilar jadvali mavjud kuzatuvlardan o‘qiladi. Yozuvlar `source=neighbor_cache` hamda `provenance.format=windows_neighbor_cache` bilan saqlanadi. Qo‘shnilar jadvali ushbu kompyuter kuzatgan IPv4 va interfeysga bog‘lanmagan IPv6 qurilmalarini qamrab oladi. Tekshirilgan qurilmalar soni nol, tarmoqning to‘liq qamrovi aniqlanmagan. Inventar saqlangan tavsiflarni va «Oldingi dalil» havolasini ko‘rsatadi. Oxirgi kesh kuzatuvi oldingi tekshiruv natijasidan alohida ko‘rsatiladi. [Microsoft IP Helper hujjati](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipnettable2)

Dalil `GET /api/audits/{auditId}` orqali ID bo‘yicha ochiladi. «Auditlar» bosh ro‘yxati va xavfsizlik ko‘rsatkichlari audit natijalarini tanlashda shu passiv kuzatuvlarni hisobga olmaydi.

## Platforma nazoratlari mezonlari

Administrator **Sozlamalar → Siyosat va mezonlar → Audit siyosati** oynasida ixtiyoriy `platformThresholds` obyektini sozlaydi. Shu obyekt `PUT /api/policy` orqali ham yuboriladi. Mezonlar butun son ko‘rinishida beriladi.

| Maydon | Nazorat | Qabul qilinadigan qiymat |
|---|---|---|
| `windowsDefenderSignatureAgeMaxDays` | Defender bazasining eng katta yoshi | 1–3650 kun |
| `linuxSshAuthTriesMax` | SSH ulanishidagi autentifikatsiya urinishlarining eng katta soni | 1–65535 ta |
| `linuxSshLoginGraceMaxSeconds` | SSH autentifikatsiyasiga beriladigan eng katta muddat | 1–2147483647 soniya |
| `adPasswordLengthMin` | Asosiy domen siyosatidagi eng kichik parol uzunligi | 1–65535 belgi |
| `adPasswordHistoryMin` | Asosiy domen siyosatida saqlanadigan oldingi parollarning eng kichik soni | 0–65535 ta |
| `adLockoutThresholdMax` | Asosiy domen siyosatida hisob bloklanishidan oldingi eng katta urinish soni | 1–65535 ta |

Mezon kiritilmagan nazorat yaroqli sonni `observed` sifatida ko‘rsatadi. SSH autentifikatsiya muddati yoki AD bloklash chegarasidagi nol cheklov o‘chirilganini bildiradi. Musbat yuqori chegara belgilansa, shunday dalil topilma bo‘ladi. Audit boshlanishda amaldagi mezonlarni oladi. `policyCriterion` tekshiruvda va topilmada mezon qiymati, birligi, solishtirish turi va siyosat versiyasini saqlaydi.

### Platforma konfiguratsiyasi dalilini import qilish

Administrator yoki auditor **Auditlar → Import** orqali `arkon-platform-evidence-v1` formatidagi UTF-8 JSON faylini yuklaydi. `POST /api/import` shu faylni `filename`, `contentBase64` va ixtiyoriy raqamli `scope` bilan qabul qiladi. Faylda 500 tagacha qurilma bo‘lishi mumkin. Har bir qurilma uchun `ip`, ixtiyoriy `mac` va kamida bitta platforma bo‘limi beriladi. Quyidagi qiymatlar format namunasi.

```json
{
  "format": "arkon-platform-evidence-v1",
  "devices": [
    {"ip": "192.0.2.10", "windows": {"enableLua": 1, "consentPromptBehaviorAdmin": 2, "secureBoot": "enabled"}},
    {"ip": "192.0.2.20", "linux": {"appArmorEnabled": true, "appArmorEnforceProfiles": 8, "appArmorComplainProfiles": 2}},
    {"ip": "192.0.2.30", "activeDirectory": {"complete": true, "policies": [
      {"minPasswordLength": 16, "passwordHistoryCount": 12, "complexityEnabled": true,
       "reversibleEncryptionEnabled": false, "lockoutThreshold": 5}
    ]}}
  ]
}
```

| Bo‘lim | Qabul qilinadigan dalil | Natijaning doirasi |
|---|---|---|
| `windows` | `enableLua` uchun `true`/`false` yoki `1`/`0`, `consentPromptBehaviorAdmin` uchun 0–5, `secureBoot` uchun `enabled`, `disabled`, `unsupported` yoki `unknown` | UAC konfiguratsiyasi, administrator so‘rovi siyosati va taqdim etilgan Secure Boot holati |
| `linux` | `appArmorEnabled` mantiqiy qiymat, `appArmorEnforceProfiles` va `appArmorComplainProfiles` uchun 0–1 000 000 oralig‘idagi butun son | AppArmor yoqilganligi va profil rejimlarining umumiy soni |
| `activeDirectory` | Ta’riflar to‘liqligi uchun `complete`, 100 tagacha anonim `policies`. Minimal uzunlik uchun 0–255, tarix uchun 0–1024, bloklash chegarasi uchun 0–65535 va ikki mantiqiy sozlama | Taqdim etilgan maxsus parol siyosati ta’riflari |

Faqat ruxsat etilgan, yaroqli qiymatlar saqlanadi. Yetishmagan nazorat `not_checked` bo‘ladi. Qurilma yozuvi takrorlansa, uning konfiguratsiyasi baholanmaydi. `assessment` fayldagi dalilga chiqarilgan bahoni, `evidence.provenance` esa fayl nomi, qator raqami va SHA-256 qiymatini bildiradi. Natijalar **Auditlar → Qurilma tafsilotlari** va texnik hisobotda ko‘rinadi. Ushbu format inventarning jonli kuzatuvlariga va muvofiqlik foiziga qo‘shilmaydi. AD bo‘yicha baho siyosat ta’riflariga tegishli. Hisobga amalda tatbiq etilgan siyosat uchun alohida dalil kerak.

## Qurilma konfiguratsiyasi dalilini import qilish

Administrator yoki auditor **Auditlar → Import** orqali `arkon-device-evidence-v1` formatidagi UTF-8 JSON faylini yuklaydi. Faylda 500 tagacha qurilma bo‘lishi mumkin. Har qatorga raqamli `ip`, ixtiyoriy `mac` va kamida bitta quyidagi bo‘lim beriladi.

```json
{
  "format": "arkon-device-evidence-v1",
  "devices": [
    {"ip": "192.0.2.11", "network": {"managementVlanId": 101, "managementAclBound": true}},
    {"ip": "192.0.2.12", "printer": {"retainCompletedJobs": false}},
    {"ip": "192.0.2.13", "iot": {"cloudServiceEnabled": true}},
    {"ip": "192.0.2.14", "nvr": {"retentionMode": "fixed_days", "configuredRetentionDays": 30}}
  ]
}
```

| Bo‘lim | Qabul qilinadigan qiymat | Dalilning doirasi |
| --- | --- | --- |
| `network` | `managementVlanId` butun son, 1–4094. `managementAclBound` mantiqiy qiymat | Boshqaruv VLAN identifikatori va boshqaruv interfeysiga ACL biriktirilishi |
| `printer` | `retainCompletedJobs` mantiqiy qiymat | Yakunlangan chop etish ishlarini qurilmada saqlash sozlamasi |
| `iot` | `cloudServiceEnabled` mantiqiy qiymat | Bulut xizmati sozlamasi |
| `nvr` | `fixed_days` rejimida `configuredRetentionDays` 1–2 147 483 647 oralig‘idagi butun son. `capacity_based` rejimida kun qiymati berilmaydi. `unknown` noma’lum holatni bildiradi | Yozuvni saqlash rejimi va sozlangan muddat |

Natijalar audit tarixida, qurilma tafsilotlarida va texnik hisobotda **Qurilma konfiguratsiyasi · Import** manbasi bilan ko‘rinadi. Taqdim etilgan sozlama `observed`, yetishmagan, zid yoki takrorlangan dalil `not_checked` bo‘ladi. Dalil bilan fayl nomi, qator raqami va SHA-256 xeshi saqlanadi. Jonli inventar, muvofiqlik hisobi va tekshirilgan qurilmalar soni uchun alohida kuzatuv talab qilinadi.

Qurilma va platforma konfiguratsiyasi uchun qayta importda asl dalil faylini tanlang. Ularning JSON hisobotlari va saqlangan natija obyektlari alohida ko‘rib chiqish uchun mo‘ljallangan. Topologiya eksporti kuzatilgan tarmoq dalilini talab qiladi.

## VLAN, ACL va qo‘shni jadvallarini qurilmadan o‘qish

**Sozlamalar → Hisoblar ombori → Hisob qo‘shish** oynasida protokolni tanlang. Bevosita qurilma profili uchun hisob doirasiga bitta raqamli IP manzil kiriting. Audit ochilganda hisobni tanlang. Hisob audit doirasi va istisnolaridan o‘tgan, unga mos manzil uchun ishlatiladi.

| Profil | Qurilmada kerak bo‘ladigan imkoniyat | Modelni solishtirish va olinadigan dalil |
| --- | --- | --- |
| SNMPv3 `bridge-lldp` | `authPriv`, o‘qish uchun Q-BRIDGE-MIB va LLDP-MIB | `expectedSysObjectId` qurilmadagi `sysObjectID` bilan solishtiriladi. Statik VLAN yozuvlari va e’lon qilingan LLDP qo‘shnilari olinadi. |
| SNMPv3 `bridge-lldp-cdp` | Oldingi profil jadvallari va CISCO-CDP-MIB o‘qish huquqi | Mos model OID bilan VLAN va LLDP qatorlariga CDP qo‘shnilari ham qo‘shiladi. |
| RESTCONF HTTPS · ACL | Tekshiriladigan TLS sertifikati, o‘qish hisobi, IETF hardware va ACL YANG modullari | `expectedModel` qurilma korpusining model nomiga mos kelganda ACL nomi, turi, qoidalar harakati va taqdim etilgan interfeys biriktirishlari olinadi. |

`POST /api/vault` uchun SNMP hisobi `kind: "snmp"`, `equipmentProfile` va `expectedSysObjectId` maydonlarini qabul qiladi. RESTCONF hisobi uchun `kind: "restconf"`, `expectedModel`, ixtiyoriy `expectedHostname` va mahalliy `caCertPath` ishlatiladi. RESTCONF porti sukut bo‘yicha 443. Matndagi TLS nomi sertifikatga tekshiriladi, ulanish hisobga biriktirilgan raqamli IPga yuboriladi.

Natija auditdagi qurilma tafsilotlarida va texnik hisobotda dalil sifatida ko‘rinadi. VLAN qatorlari statik konfiguratsiya, LLDP/CDP qatorlari qurilma e’lon qilgan qo‘shnichilik, ACL qatorlari esa qurilmadagi sozlama darajasida talqin qilinadi. Model mos kelmasa, ushbu qo‘shimcha jadvallar yig‘ilmaydi. Jadvallardagi qo‘shni yozuvlari audit doirasini kengaytirmaydi.

Protokol asoslari. [RFC 4363 — Q-BRIDGE-MIB](https://www.rfc-editor.org/rfc/rfc4363.html) · [IEEE LLDP-MIB](https://www.ieee802.org/1/files/public/MIBs/LLDP-MIB-200505060000Z.mib) · [Cisco MIB ma’lumotnomasi](https://www.cisco.com/c/ja_jp/td/docs/vauc/iptelep/ucmgr-callmgr-/ag/051/mgd-srvcs/cisco-mibs.html) · [RESTCONF](https://www.rfc-editor.org/rfc/rfc8040.html) · [IETF hardware modeli](https://www.rfc-editor.org/rfc/rfc8348.html) · [IETF ACL modeli](https://www.rfc-editor.org/rfc/rfc8519.html)

## Exclusive mutatsiyalar

Restore, knowledge update va retention audit aktiv yoki workerlar hali tugayotgan bo‘lsa409 qaytaradi. Restore bilan bir vaqtda navbatga tushgan start eski session bilan davom eta olmaydi. Account role/password/disabled o‘zgarishi sessionlarni bekor qiladi; frontend qayta loginni ochadi.

## Xatolar

400 — invalid input;401 — login/session;403 — CSRF/origin/role/license;404 — yo‘q yozuv;409 — conflicting lifecycle;413 — transport hajmi;429 — login rate limit. Server xatosi sirli tracebackni HTTPga chiqarmaydi. Frontend xatoni yashirmasdan ko‘rsatadi; haqiqiy xizmat ulanmadi degan vaziyatda demo natija chiqarmaydi.
