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

## Til (REP-10)

Interfeys har so‘rovda `Accept-Language: uz` yoki `ru` yuboradi. Xato va holat xabarlari shu tilda qaytadi; sarlavha bo‘lmasa yoki tanilmasa sozlamadagi `language`, u ham bo‘lmasa o‘zbekcha olinadi. Saqlangan audit, snapshot va JSON maydon nomlari tilga bog‘liq emas, ular har doim o‘zbekcha manba holida qoladi; tarjima faqat javob va hisobot ko‘rsatilganda qilinadi. Katalogsiz matn o‘zbekcha qoladi. Batafsil: [I18N.md](I18N.md).

## Noto‘g‘ri tuzilgan so‘rovlar (TZ 22)

Hech bir yozuv yo‘li noto‘g‘ri tuzilgan so‘rovga `500` bermaydi; sabab o‘zbekcha (yoki `Accept-Language` bo‘yicha ruscha) xabar bilan `4xx` bo‘ladi (`backend/tests/test_input_robustness.py` barcha yozuv yo‘llarini 21 xil buzilgan tana bilan sinaydi). `ValueError` `400`, topilmagan obyekt `404`, holatga mos kelmaydigan amal `409`. JSON tana yaroqsiz bayt, UTF-8 xatosi yoki obyekt/ro‘yxat bo‘lmagan qiymat bo‘lsa `400` («JSON so‘rovi noto‘g‘ri.»); 64 darajadan chuqur o‘ralgan hujjat `400` («JSON so‘rovi juda chuqur o‘ralgan.»). Maydon turi noto‘g‘ri bo‘lsa (masalan, `scope` yoki `action` matn emas, saqlash muddati butun son emas, hisobot turi matn emas) ham `400`. `POST /api/import` buzilgan XLSX uchun «XLSX fayli o‘qilmadi.», buzilgan CSV uchun «CSV formati noto‘g‘ri.» bilan `400` qaytaradi; javobdagi `importSummary.unassignedFindings` bitta qurilmaga aniq bog‘lanmagani uchun import qilinmagan topilmalar sonini beradi (qurilma topilmagan yoki bir IP manzilda bir nechta qurilma bor), va shu haqda `limitations` ichida qator bo‘ladi.

## Endpointlar va vakolat

| Endpoint | Amal | Vakolat |
|---|---|---|
| `/api/bootstrap` | Lokal capability, auth holati, CSRF; `language` (sozlamadagi til) va `languages` (`["uz", "ru"]`) | Anonymous |
| `/api/i18n/catalog?lang=ru` | `{language, source: "uz", entries}`: servis matnlarining (tekshiruv sarlavhalari, sabablar, tavsiyalar, xabarlar) ruscha katalogi; noma’lum til `400` | Auth |
| `/api/setup`, `/api/login` | Birinchi admin / kirish | Anonymous + CSRF |
| `/api/logout`, `/api/password`, `/api/activity` | Chiqish, parol, haqiqiy faollik | Auth + CSRF |
| `/api/audits` GET | Tarix | Barcha hisoblar |
| `/api/network/local` GET | Shu kompyuterning o‘z IPv4 interfeyslari asosida doira taklifi (quyiga qarang) | Admin, auditor |
| `/api/audits` POST, `/{id}/control` | Yangi audit / boshqarish | Admin, auditor |
| `/api/inventory`, `/api/findings` | Dalillar | Barcha hisoblar |
| `/api/audits/{id}/topology` GET | Saqlangan auditdan hosil qilingan segmentlar, tugunlar, dalilli bog‘lanishlar va segment matritsasi (quyiga qarang: «Topologiya, tasnif, o‘zgarishlar va inventar kartasi») | Barcha hisoblar |
| `/api/audits/{id}/directions` GET | Audit yo‘nalishlari bo‘yicha qamrov va muvofiqlik (TZ 21.1; quyiga qarang) | Barcha hisoblar |
| `/api/audits/{id}/devices/{deviceId}/software` GET | Qurilma dasturlar ro‘yxati ko‘rinishi (TZ 20 software_inventory; quyiga qarang) | Barcha hisoblar |
| `/api/inventory/changes` GET | Jonli auditlar orasidagi inventar o‘zgarishlari (LAN-07) | Barcha hisoblar |
| `/api/inventory/{id}/profile` PUT | Inventar kartasidagi mas’ul va joy (LAN-06) | Admin, auditor (CSRF) |
| `/api/audits/{id}/findings/{findingId}` PATCH | Workflow | Admin, auditor; risk acceptance faqat admin |
| `/api/audits/{id}/report` | `format`, `type`, `compareId`, `sections`, `exclude`, `marking`, `notice`, `mask`, `complianceVersion`, `language` (quyiga qarang: «Hisobotlar, normativ katalog va yaxlitlik»); har yaratilgan hisobot o‘zgarmas versiya sifatida saqlanadi | Barcha hisoblar |
| `/api/compare?older=...&newer=...` | Konservativ taqqoslash | Barcha hisoblar |
| `/api/vault` GET | Faqat redacted metadata | Admin, auditor |
| `/api/vault` POST/DELETE | Scoped sirlar | Admin |
| `/api/users` GET/POST/PATCH | Hisoblar | Admin |
| `/api/settings`, `/api/policy`, `/api/compliance` | GET / PUT | GET auth; PUT admin |
| `/api/import` | JSON/CSV/XLSX/XML/TXT | Admin, auditor |
| `/api/backup`, `/api/restore`, `/api/retention/prune` | Zaxira, tiklash va eski bitta muddatli tozalash (yuridik ushlab turishdagi auditni o‘tkazib yuboradi; yangi mijozlar `/api/retention/apply` dan foydalanadi) | Admin |
| `/api/knowledge`, `/api/license` | Holat / signed import; litsenziya holati ([SET-21](#sozlamalar-set-0122)) | GET auth; POST admin |
| `/api/knowledge/search` | Imzolangan paketdan CVE, mahsulot yoki CPE bo‘yicha qidirish (`q`, `limit`) | Auth |
| `/api/knowledge/rollback` | Oldingi bilim paketiga qaytarish | Admin |
| `/api/nuclei` | Nuclei holati (sozlangan yo‘l va xesh, versiya, shablonlar); skaner ishga tushirmaydi | Auth |
| `/api/v2-permissions` GET / POST, `/{id}/revoke` POST | V2 uchun yozma ruxsat yozuvlari (kim, hujjat, doira, istisno, muddat) | GET admin, auditor; POST admin |
| `/api/audits/{id}/findings/{findingId}/retest` POST | Bitta topilmani qayta tekshirish; natija yangi dalil sifatida ish jarayoniga yoziladi | Admin, auditor |
| `/api/vulnerabilities` GET | Zaifliklar tarixi (`assetId` yoki `cve` bo‘yicha, auditlar kesimida) | Auth |
| `/api/risk/*`, `/api/audits/{id}/risk`, `/risk/register`, `/reassessments` | Xavf formulasi, muhimlik, himoya choralari, reyestr, tarix, qayta baholash ([RISK-01…16](#xavf-modeli-muhimlik-himoya-choralari-reyestr-tarix-va-qayta-baholash-risk-0116)) | GET auth; yozish admin, auditor; himoya chorasi qo‘shish faqat admin |
| `/api/connection-methods` GET | Ruxsat etilgan va rad etilgan ulanish usullari katalogi ([CON-02…09](#ulanish-usullari-hisob-turi-va-vakolat-con-0209)) | Admin, auditor, viewer |
| `/api/license/request` | `.arkreq` | Admin |
| `/api/logs` | Audit zanjiri; javob ichidagi `integrity` zanjirni shu zahoti tekshiradi (`valid`, `count`, `head`, `reason` = `gap`, `payload`, `previous` yoki `digest`, `brokenIndex`, `limitation`) va buzilishni ko‘rsatadi: jurnal jimgina tuzatilmaydi. Matn va tafsilotlar yuborilishidan oldin `redaction.py` qoidalaridan o‘tadi | Admin; auditor o‘z cheklangan amallari |
| `/api/logs/verify` POST | Jurnal zanjirini hozir tekshiradi; ixtiyoriy `checkpoint` (oldin yuklab olingan fayl) bilan solishtiradi: `checkpoint.status` = `match`, `extended`, `truncated`, `rewritten`, `foreign` (boshqa o‘rnatish) yoki `invalid`; faqat `match` va `extended` da `valid=true`. Buzilgan yoki soxtalashtirilgan fayl (ASCII bo‘lmagan matn, noto‘g‘ri uzunlik, `NaN`, obyekt, boshqa shakldagi maydon) `500` emas, `status=invalid` va `valid=false` beradi; zanjirning o‘zi butun bo‘lsa `chainValid=true` qoladi. Hech narsa yozmaydi va tuzatmaydi | Admin, auditor (CSRF) |
| `/api/logs/checkpoint` POST | O‘rnatishning maxfiy kaliti bilan HMAC-SHA256 orqali muhrlangan nazorat nuqtasi (yozuvlar soni va zanjir boshi; jurnal mazmuni va sir yo‘q) `ARKON_Journal_Checkpoint.json` fayli sifatida; administrator uni ma’lumot papkasidan tashqarida saqlaydi | Admin (CSRF) |
| `/api/diagnostics` GET | `ARKON_Diagnostics.json`: faqat nomlangan faktlar (versiya, platforma, modul bor-yo‘qligi, sozlama qiymatlari soni, jurnal yaxlitligi, yozuvlar soni, egress holati, oxirgi 50 jurnal qatorining `seq`, `at`, `action` maydonlari); manzil, hisob nomi, parol, kalit va sozlama matni kirmaydi, natija yana bir bor `redaction.py` dan o‘tadi; `diagnostics.exported` jurnalga yoziladi | Admin |
| `/api/software-update` GET | Dastur yangilash holati: `currentVersion`, `trustConfigured` (mahkamlangan kalit bor-yo‘qligi), kutayotgan paket (`pending`), oxirgi qo‘llangan yangilanish (`applied`), `canRollback`, `restartRequired`, `lastFailure`, `history`, `frozen` (kompilyatsiya qilingan dastur joyida yangilanmaydi) | Admin |
| `/api/software-update` POST | Imzolangan dastur paketini qabul qilish (`filename`, `contentBase64`): imzo, mahkamlangan ochiq kalit, SHA-256, versiya, fayl ro‘yxati va yo‘llar tekshiriladi; paket faqat keyingi ishga tushirishda qo‘llash uchun saqlanadi. Audit ketayotganda `409`, tekshiruvdan o‘tmagan paket `400` va `software.rejected` jurnalga yoziladi | Admin (CSRF) |
| `/api/software-update` DELETE | Kutayotgan paketni bekor qilish | Admin (CSRF) |
| `/api/software-update/rollback` POST | Oxirgi yangilashdan oldin saqlangan fayllarni qaytarish; ishlayotgan jarayon qayta ishga tushgunga qadar eski kodni ushlab turadi | Admin (CSRF) |
| `/api/catalog` | TZ implementatsiya holati | Auth |

Oddiy importlar32 MiB, restore128 MiB. `filename` faqat basename, `contentBase64` valid base64. XML entity/DTD, archive traversal va unsupported formats rad etiladi.

### Yuqori vakolatli hisob va qayta autentifikatsiya (SEC-08)

`domainAdmin` belgisi bor hisobdan (Domain Admin) har foydalanishda operator o‘z parolini yana kiritadi: `POST /api/audits` (`credentialIds` ichida shunday hisob bo‘lsa), topilmani qayta tekshirish (`.../retest`, hisob kerak bo‘lsa) va `POST /api/vault/{id}/test` shu shartga bo‘ysunadi. Tekshiruv tanasida `reauthentication: {"password": "…"}` bo‘ladi; u so‘rovdan birinchi bo‘lib olib tashlanadi, shuning uchun dvigatelga, jurnalga yoki snapshotga yetib bormaydi. Parol yo‘q yoki noto‘g‘ri bo‘lsa `403` (audit boshlanmaydi, hisob ishlatilmaydi), urinishlar ko‘p bo‘lsa kirishdagi kabi `429`, 1024 belgidan uzun bo‘lsa `400`. Jurnalga faqat `credential.reauthenticated` yoki `credential.reauth_failed` (hisob identifikatori bilan, parolsiz) yoziladi. Domain Admin parolining xotiradagi nusxasi (standart holda) sessiya tugashi bilan (chiqish, parol almashtirish, bo‘sh turish yoki umr muddati tugashi, sessiya siqib chiqarilishi) ham o‘chiriladi; 1 soatlik umumiy chegara saqlanadi. Imtiyozli bo‘lmagan hisoblar uchun `reauthentication` e’tiborga olinmaydi va talab qilinmaydi.

### Jurnal, diagnostika va dastur yangilash (SEC-13, 14, 15, 20)

* `/api/logs` va `/api/logs/verify` jurnalni o‘zgartirmaydi; buzilgan zanjir `valid=false` bilan ko‘rinib turadi va avtomatik tuzatilmaydi. Tashqi nazorat nuqtasi bo‘lmasa jurnal oxirini olib tashlash aniqlanmasligi mumkin (`limitation` matni shuni aytadi).
* `/api/diagnostics` va jurnal, xato javoblari hamda hisobotlardagi matn `redaction.py` qoidalaridan o‘tadi: maydon nomi bo‘yicha (parol, kalit, token, community…) va matn shakli bo‘yicha (PEM blok, `Authorization`, `user:parol@manzil`, NTLM xesh, `kalit=qiymat`). Qoidalar tasvirlamagan shakldagi sirni topa olmaydi.
* `/api/software-update` faqat Ed25519 imzolangan va mahkamlangan `trust/software-public.pem` kaliti bilan tasdiqlangan paketni qabul qiladi (kalit sozlanmagan bo‘lsa har qanday paket rad etiladi). Kompilyatsiya qilingan (`frozen`) dastur uchun paket qabul qilinmaydi: yangi installerni ishga tushirish kerak. Paket faqat keyingi ishga tushirishda `run_arkon.py` (`software_update.launcher_start`) orqali qo‘llanadi: avval oldingi fayllar saqlanadi, so‘ng almashtiriladi; yarim qolgan almashtirish keyingi ishga tushirishda oldingi fayllarga qaytariladi; xizmat holatiga yetmagan yangi versiya esa qo‘llagan start va undan keyingi bitta startdan keyin, uchinchi startda qaytariladi (yangi versiya xizmat holatiga yetganda tasdiqlanadi: brauzer rejimida API `lifespan`i, `--native` rejimda `run_arkon.attach_native` o‘rnatgan NiceGUI ilgagi). Bir xil paket qayta qo‘llanmaydi.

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

## Topologiya, tasnif, o‘zgarishlar va inventar kartasi

Bu bo‘lim TZ 6.1, 20 va 21, shuningdek LAN-05…08 uchun. Hammasi saqlangan auditlardan o‘qishda hosil qilinadi: hech narsa tarmoqqa yuborilmaydi va saqlangan snapshot o‘zgarmaydi (faqat `assetprofile` yozuvi mas’ul va joy uchun yoziladi).

**`GET /api/audits/{auditId}/topology`** — javob `schema`, `auditId`, `source`, `snapshotSha256`, `observer` (audit kompyuteri adapterlari), `segments`, `nodes`, `unresolved`, `links`, `matrix`, `counts`, `kinds`, `limits`.

| Maydon | Ma’no |
| --- | --- |
| `links[].kind` | `physical` — faqat tarmoqdan olingan va ikki tomon bir-birini LLDP/CDP orqali e’lon qilgan, nomi bir qiymatli moslashgan bog‘lanish; `logical` — shlyuz yoki NVR kanali; `estimated` — bir tomonlama e’lon yoki import da’vosi (`basis=import_declared`; importdan hech qachon `physical` chiqmaydi); `unknown` — qo‘shni nomi auditdagi qurilmaga aniq mos kelmadi: `unresolved` ro‘yxatida, xaritada chizilmaydi |
| `links[].evidence` | Dalil havolalari: `checkId`, `sha256`, vaqt (8 tagacha); bir juftlik va tur takrorlansa yangi chiziq emas, dalil qo‘shiladi |
| `nodes[]` | Qurilma, segment, `classification` (rol, ishonch darajasi, sabab, muqobil), `reasons`, `conflict` |
| `segments[]` | Segment: `kind` (`adapter`, `zone`, `prefix`), `certainty` (`confirmed` — audit kompyuterining adapter tarmog‘i; `policy` — siyosatdagi zona; `estimated` — faqat manzil prefiksi bo‘yicha guruhlash), `basis`, `cidrs` |
| `matrix` | Zonalar kesishmasi: `violation`, `observed_clean` («Ochiq kuzatilmadi» — hech qachon «mos» emas), `not_checked`, `out_of_scope`. `compliant` va `blocked` holatlari ataylab berilmaydi (`blocked.available=false`): ochiq portning kuzatilmasligi to‘siq borligini isbotlamaydi |
| `limits` | Cheklovlar matni; dalil yo‘q joyda «ulanmagan» emas, «ma’lum emas» deyiladi; LLDP/CDP qo‘shni nomlari tekshirilmaydi (qurilma boshqa qurilma nomini yozishi mumkin), shu sabab «tasdiqlangan fizik» faqat ikki tomon yozgan matnning mosligi, kabelni ko‘rib tekshirish emas |

Oflayn konfiguratsiya snapshoti uchun `400` («Oflayn konfiguratsiya dalilidan tarmoq topologiyasi shakllanmaydi»). SVG va PNG eksport hisobot oxirgi nuqtasining `format=svg` yoki `format=png` qiymati bilan olinadi (`report_topology.py`): faqat dalilli bog‘lanishlar chiziladi va ular jadvalda ham sanaladi; `unknown` bog‘lanish chizilmaydi.

**Qurilma tasnifi (LAN-05).** `GET /api/inventory` va auditdagi har qurilma `classification` maydoniga ega: `role` (`domain_controller`, `server`, `endpoint`, `network_device`, `router`, `switch`, `firewall`, `access_point`, `camera`, `nvr`, `printer`, `nas`, `virtualization`, `it_iot`, `unknown`), `confidence` (`confirmed`, `likely`, `tentative`, `unknown`), `reasons`, `evidence`, `alternatives`, `conflict`, `rulesVersion`. Rol port, banner yoki MAC prefiksidan olinmaydi; faqat qurilma o‘zi deklaratsiya qilgan dalildan (Windows domen roli, LDAP rootDSE, SNMP sysServices/sysDescr, importdagi da’vo — importdan faqat `tentative`). Ikki tasdiqlangan dalil zid bo‘lsa natija `unknown` va `conflict=true`. Eski auditda saqlanmagan bo‘lsa, javobda `computedOnRead=true` bilan hozir hisoblangan qiymat beriladi, snapshot o‘zgarmaydi. `sysDescr` matnidagi so‘zlar (firewall, AP, NAS, virtualizatsiya, router, switch) faqat `tentative`: mahsulot nomi to‘liq so‘z bo‘lishi, `router`/`switch` kabi umumiy so‘z esa yolg‘iz turishi kerak (`router-config-tool` rol bermaydi). Hisobsiz oddiy tarmoq auditida port va banner rol bermagani uchun ko‘p qurilma `unknown` qoladi.

**`GET /api/inventory/changes` (LAN-07)** — `{schema, origin: "live", audits, kinds, counts, total, truncated, rows, limits}`. `kinds`: `new_asset`, `reappeared`, `not_observed`, `ip_changed` (bir MAC boshqa IPda; yozuvlar birlashtirilmaydi, «nomzod»), `mac_on_several_addresses` (bir MAC bir vaqtda bir nechta manzilda: xulosasiz), `service_opened`, `service_closed`, `version_changed` (xizmat yoki OS versiyasi, ikki tomon ham o‘qilgan bo‘lsa). Faqat jonli (`network`) auditlar taqqoslanadi; birinchi jonli audit boshlang‘ich holat hisoblanadi, o‘zgarish emas. Timeout, javob bermagan qurilma, import, demo, qo‘shni suratlari va buzilgan kirish hech qachon o‘zgarish bo‘lmaydi. Har qator ikki tomonning dalil SHA-256 qiymatini keltiradi. Taqqoslanmaydi: o‘rnatilgan dasturlar ro‘yxati va UDP.

**`PUT /api/inventory/{assetId}/profile` (LAN-06)** — admin yoki auditor, CSRF. Tana: `{"owner": "…", "location": "…"}` (ikkalasi ixtiyoriy, har biri 120 belgigacha, bosma belgilar; bo‘sh qiymat maydonni tozalaydi; boshqa maydon yoki o‘zgarishsiz so‘rov `400`). Qurilma inventarda bo‘lmasa `400`. Javob — yangilangan inventar yozuvi: `profile` ichida `owner` va `location` (`value`, `source` = `operator` yoki `evidence`, `by`, `at`, almashtirilgan import qiymati `evidenceValue`), `history` (oxirgi 20 o‘zgarish) va `criticality` (riskasset). Audit jurnaliga faqat `inventory.profile.updated` va o‘zgargan maydon nomlari yoziladi.

**`GET /api/audits/{auditId}/directions` (TZ 21.1)** — saqlangan auditdan hosil qilingan «Audit yo‘nalishlari» ko‘rinishi: `{schema: "arkon-directions-1", auditId, source, snapshotSha256, directions, limits}`. `directions[]`: `key` (`ad`, `windows`, `linux`, `endpoint_protection`, `camera`, `network`, `printer_iot`, `web`), `label`, `section`, `needs` (nima kerakligi), `devices`, `results`, `outcomes`, `compliant`, `failed`, `observed`, `notChecked`, `notApplicable`, `coveragePercent`, `compliancePercent`, `catalogCodes`, `codesWithResult`, `codesExecuted`, `reasons` (eng ko‘p uchragan uchta sabab, tekshiruvlarning o‘z matnidan), `state` (`no_results`, `imported`, `has_results`). Qamrov (bajarilgan / qo‘llanadigan) va muvofiqlik (mos / mos yoki mos emas aniq bo‘lganlar) `analysis.check_metrics` bilan bir xil va alohida hisoblanadi; muvofiqlikni hisoblash uchun aniq natija yo‘q bo‘lsa `compliancePercent` `null`. Faqat katalog kodli natijalar sanaladi (xom o‘qish yozuvlari, masalan `WIN-COMPUTER`, sanalmaydi); import qilingan snapshotda hamma natija «tekshirilmagan». Natijasi yo‘q yo‘nalish `no_results` bo‘lib qoladi, hech qachon «mos» emas. Sessiya talab qilinadi; auditi yo‘q bo‘lsa `404`.

**`GET /api/audits/{auditId}/devices/{deviceId}/software` (TZ 20 software_inventory)** — bir qurilmaning dasturlar ro‘yxati, faqat saqlangan dalildan (`WIN-SOFTWARE`, `LIN-PACKAGES`): `{schema: "arkon-software-1", deviceId, sources, items, total, repeated, viewLimited, complete, limits}`. `sources[]`: `kind` (`windows`, `linux`), `label`, `state` (`read`, `partial`, `not_read`, `not_applicable`, `invalid`), `reason`, `evidence` (`checkId`, `sha256`, `observedAt`), `rows`, qo‘shimcha `skipped` / `invalid` / `manager`. `items[]`: `name`, `version`, `publisher`, `arch`, `origin`, `repeats` (aynan bir xil qator bir marta ko‘rsatiladi, takror soni aytiladi). Bo‘sh javob «dasturlar yo‘q» emas, `not_read`; kesilgan yoki yaroqsiz yozuvli ro‘yxat `partial` va `complete=false`; Windowsda asosiy 64-bit `Uninstall` bo‘limidan hech narsa o‘qilmasa ro‘yxat `not_read`. Ro‘yxat tashkilot ruxsat/taqiq ro‘yxati yoki CVE bilan solishtirilmaydi va zaiflik xulosasi chiqarilmaydi (`limits`). Ko‘rinish `5000` qatorgacha (`viewLimited`). Auditda qurilma bo‘lmasa `404`; javobda hisob ma’lumoti yo‘q.

**Import turlari (LAN-08).** `POST /api/import` javobidagi `importSummary` `kind` va `kindLabel` ni qaytaradi. CSV da `DnsHostName` va `DistinguishedName`/`SamAccountName`/`ObjectClass`/`OperatingSystem` ustunlari bo‘lsa `ad_computers`, `IPAddress` va `ClientId` bilan `LeaseExpiryTime`/`AddressState`/`ScopeId` bo‘lsa `dhcp_leases` deb tanib olinadi; boshqa jadval umumiy CSV bo‘ladi. IP ustunisiz MAC jadvali rad etiladi (DNS yoki ARP so‘rovi yuborilmaydi). JSON faylda yuqori darajadagi `links: [{"from": "10.1.0.1", "to": "10.1.0.5", "portA": "Gi0/1", "portB": "eth0"}]` ro‘yxati bo‘lishi mumkin: uchlari noyob IP yoki fayldagi noyob identifikator bo‘yicha topiladi; topilmagan, takroriy va o‘ziga qaytgan juftliklar sanaladi (`importSummary.links`: `declared`, `imported`, `unresolved`, `duplicates`, `truncated`), 500 tagacha saqlanadi va xaritada faqat `estimated` bo‘ladi. `links` ro‘yxat bo‘lmasa `400`.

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
| `webCertificateExpiryMinDays` | Veb-xizmat sertifikati tugashiga qolishi kerak bo‘lgan eng kam muddat | 1–3650 kun |
| `webHstsMaxAgeMinDays` | `Strict-Transport-Security` `max-age` qiymatining eng kam muddati | 1–3650 kun |
| `cameraRetentionMinDays` | Kamera/NVR yozuvlarining ONVIF orqali o‘qilgan eng eski va eng yangi qaydi oralig‘i uchun eng kam muddat (CAM-20) | 1–3650 kun |
| `cameraAdminAccountsMax` | Kamera/NVR dagi Administrator darajali hisoblarning eng ko‘p soni (CAM-22) | 1–1000 ta |

Mezon kiritilmagan nazorat yaroqli sonni `observed` sifatida ko‘rsatadi. SSH autentifikatsiya muddati yoki AD bloklash chegarasidagi nol cheklov o‘chirilganini bildiradi. Musbat yuqori chegara belgilansa, shunday dalil topilma bo‘ladi. Audit boshlanishda amaldagi mezonlarni oladi. `policyCriterion` tekshiruvda va topilmada mezon qiymati, birligi, solishtirish turi va siyosat versiyasini saqlaydi.

Kamera mezonlari ONVIF dalili o‘qilgan qurilma uchun baholanadi. `cameraRetentionMinDays` kunlarda beriladi, `CAM-20` o‘lchovi esa soniyada saqlanadi. `CAM-20` o‘lchovi faqat ONVIF yozuvlar xulosasida yozuvlar soni 1 va undan ko‘p bo‘lib, eng eski va eng yangi qayd yaroqli va ishonchli bo‘lganda mavjud (yuqoridagi jadvalga qarang); `CAM-22` o‘lchovi faqat barcha hisoblar to‘liq o‘qilganda mavjud. Sig‘imga bog‘liq saqlash rejimi uchun muddat kutilmaydi. Mezon kiritilmasa `CAM-20` va `CAM-22` faqat o‘lchovni `observed` sifatida ko‘rsatadi.

Veb mezonlari har bir veb-port uchun alohida baholanadi. `webHstsMaxAgeMinDays` kunlarda beriladi, `WEB-HSTS-MAX-AGE` o‘lchovi esa soniyada saqlanadi.

## Veb-xizmat nazoratlari

Audit TZ 12.2-bo‘limdagi nazoratlarni (WEB-01…12) faqat audit doirasidagi hostlarning veb-portlarida, o‘qish rejimida bajaradi. Har bir veb-portga bitta `HEAD /` so‘rovi yuboriladi. HTTPS portda so‘rov faqat sertifikat audit kompyuterida tekshiruvdan o‘tganda yuboriladi. Ishonchsiz sertifikatli xizmatda faqat sertifikat o‘qiladi va sarlavha, cookie, banner nazoratlari `not_checked` bo‘lib, sababi ichki CA ni audit kompyuteriga o‘rnatish zarurligini ko‘rsatadi. Yo‘naltirish manzili faqat dalil sifatida saqlanadi va unga ergashilmaydi. Cookie qiymati hamda autentifikatsiya nonce‘lari saqlanmaydi.

| Nazorat | Mazmun | Dalil usuli |
|---|---|---|
| `WEB-01` | Veb-xizmatlarni aniqlash va tekshirilgan portlar to‘liqligi | `web_service_discovery` |
| `WEB-02` | Server turi va versiyasi (`Server` va shunga o‘xshash sarlavhalar) | `web_response_analysis` |
| `WEB-03` | TLS sertifikati: ishonch, nom, muddat, kalit va imzo algoritmi, `WEB-CERT-EXPIRY` muddat o‘lchovi | `tls_handshake` |
| `WEB-04` | SSLv2, SSLv3, TLS 1.0 va 1.1 qabul qilinishi (TLS 1.2 va 1.3 nazorat sifatida) | `tls_version_matrix` |
| `WEB-05` | HTTP xavfsizlik sarlavhalari, `WEB-HSTS-MAX-AGE` o‘lchovi | `web_response_analysis` (`https_head`, `http_head` dan) |
| `WEB-06` | Himoyalanmagan HTTP va shifrlanmagan kanaldagi Basic autentifikatsiya | `web_response_analysis` (`http_head` dan) |
| `WEB-07` | Boshqaruv interfeysi belgilari (faqat `observed`, ochiqlik baholanmaydi) | `web_response_analysis` |
| `WEB-08` | Veb-server CVE nomzodlari (imzolangan bilim paketi bo‘lsa) | `offline_knowledge_lookup` |
| `WEB-09` | Veb-xizmat konfiguratsiyasi: ortiqcha ma’lumot va xavfli sozlama belgilari | `web_response_analysis` |
| `WEB-10` | Tashkilot siyosatidagi ruxsat etilgan veb-portlar va HTTP qoidasi | `web_policy_facts` |
| `WEB-11` | Taqiqlangan veb-dasturlar | `web_policy_facts` |
| `WEB-12` | Cookie xavfsizlik atributlari (`Secure`, `HttpOnly`, `SameSite`) | `web_response_analysis` |

Topilma kodlari: `WEB-HEADERS`, `WEB-COOKIE`, `WEB-DISCLOSURE`, `WEB-HTTP-BASIC-AUTH`, `WEB-TLS-LEGACY`, `WEB-CERT-WEAK-KEY`, `WEB-CERT-WEAK-SIGNATURE`, `WEB-POLICY-PORT`, `WEB-POLICY-HTTP`, `WEB-POLICY-SOFTWARE`. Sinab bo‘lmagan, noaniq, kesilgan yoki yaroqsiz dalil hech qachon `pass` bo‘lmaydi. Tekshirilmagan holat sababi bilan `not_checked` bo‘ladi.

Dalil to‘liq o‘qilgan bo‘lsagina baholanadi:

- Sarlavha qiymati saqlanadigan uzunlikdan (CSP uchun 8192, `Permissions-Policy` uchun 1024, boshqalar uchun 512 belgi) uzun bo‘lsa, u `truncatedHeaders` ro‘yxatiga yoziladi va shu sarlavhaga tegishli qoida (HSTS, `X-Content-Type-Options`, clickjacking, CSP) `not_checked` bo‘ladi. Kesilgan `Server` sarlavhasidan versiya olinmaydi.
- Bir necha marta berilgan sarlavha noaniq hisoblanadi. `Content-Type` takrorlansa, javob HTML ekani noma’lum bo‘ladi va clickjacking hamda CSP qoidalari `not_checked` bo‘ladi. Takrorlangan `X-Powered-By`, `X-AspNet-Version` va `X-AspNetMvc-Version` dan mahsulot yoki versiya olinmaydi. Oraliq `1xx` javoblar (masalan, `103 Early Hints`) o‘qib o‘tiladi va sarlavhalar yakuniy javobdan olinadi; yakuniy javob kelmasa yoki `101` bo‘lsa, sarlavha va cookie nazoratlari `not_checked` bo‘ladi.
- `WEB-06` da yo‘naltirish faqat bitta, to‘liq `Location` bo‘lib, u `https://` bilan boshlanib host nomini ko‘rsatgandagina `pass` bo‘ladi. `Location` takrorlangan, kesilgan, hostsiz (`https://`, `https:///x`) yoki yaroqsiz bo‘lsa, manzil noaniq: `WEB-06` `not_checked` bo‘ladi, `NET-HTTP-CLEARTEXT` topilmasi qoladi va `WEB-10` dagi `redirect_only` qoidasi shu port uchun baholanmaydi. Yo‘naltirishga hech qachon ergashilmaydi.
- Sertifikat kaliti yoki imzo algoritmi o‘qilmasa (`signatureReadable: false`, kalit o‘lchami yo‘q), `WEB-03` `pass` bo‘lmaydi, `not_checked` qoladi. `signatureHash` bo‘sh bo‘lishi faqat Ed25519 va Ed448 kabi alohida xesh ishlatmaydigan imzo uchun, o‘qish aniq muvaffaqiyatli bo‘lganda qabul qilinadi.
- `WEB-04` da eski versiyaga ogohlantirishsiz yopilgan ulanish rad etish deb hisoblanadi, lekin dalilda `silent` deb belgilanadi va sababda aytiladi: xavfsizlik devori ham shunday yopishi mumkin. Javobsiz qolgan, vaqti tugagan yoki OpenSSL sinay olmagan versiya rad etilgan hisoblanmaydi.
- `WEB-10` da HTTPS ro‘yxatidagi port sertifikat bilan (`tlsConfirmed`) yoki HTTP javobi bilan tasdiqlanmasa, `forbid` va `redirect_only` qoidalari u uchun baholanmaydi: port shifrlanmagan HTTP berayotgan bo‘lishi mumkin. Ishonchsiz sertifikatli port TLS bilan javob bergani uchun tasdiqlangan hisoblanadi.
- Anti-forgery cookie (`XSRF-TOKEN`, `csrftoken` va shunga o‘xshash nomlar) sahifa skripti o‘qishi uchun mo‘ljallangani sababli `HttpOnly` talab qilinmaydi; `Secure` va `SameSite` baribir tekshiriladi.

`PUT /api/policy` quyidagi maydonlar orqali veb-qoidalarni qabul qiladi.

| Maydon | Qiymat | Ma’nosi |
|---|---|---|
| `webAccess.allowedPorts` | 1–200 ta noyob port (1–65535) | Shundan tashqari veb-portlar `WEB-POLICY-PORT` topilmasini beradi |
| `webAccess.httpPolicy` | `allow`, `redirect_only` yoki `forbid` | Shifrlanmagan HTTP uchun qoida. `redirect_only` HTTPS ga yo‘naltirmaydigan HTTP xizmatni, `forbid` har qanday HTTP xizmatni topilma qiladi |
| `forbiddenSoftware` | `mahsulot` yoki `mahsulot/versiya-prefiksi` | Bannerda e’lon qilingan mahsulot mos kelsa, `WEB-POLICY-SOFTWARE` topilmasi `suspected` ishonchlilik bilan chiqadi. Versiya prefiksi nuqta chegarasida solishtiriladi |

`webAccess` bo‘sh bo‘lsa, WEB-10 baholanmaydi. Taqiqlangan dasturga mos kelmaslik, bannerlar o‘qilgan bo‘lsa ham, dastur yo‘qligini isbotlamaydi va `observed` bo‘lib qoladi. Bannerlar umuman o‘qilmasa, WEB-11 `not_checked` bo‘ladi. Siyosat audit boshlanishida olinadi va audit nuqtalarida hamda import paytida dalilga qo‘llanadi; saqlangan natija keyinroq qayta baholanmaydi, jonli audit dalili o‘zgarmaydi.

`WEB-08` faqat imzolangan bilim paketida `web-banner` dalil turidagi yozuvlar bo‘lsa nomzod beradi. Moslik doim `candidate` bo‘lib, qo‘lda tasdiqlashni talab qiladi, chunki versiya veb-serverning o‘zi e’lon qilgan sarlavhadan olinadi va soxtalashtirilgan yoki yashirilgan bo‘lishi mumkin.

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
| `windows` | `enableLua` uchun `true`/`false` yoki `1`/`0`, `consentPromptBehaviorAdmin` uchun 0–5, `secureBoot` uchun `enabled`, `disabled`, `unsupported` yoki `unknown`; ixtiyoriy `passwordPolicy` obyekti ([Lokal parol siyosatini import qilish](#lokal-parol-siyosatini-import-qilish-win-13)); ixtiyoriy `gpresultXml`, `auditPolicyCsv`, `laps` va `backup` ([Windows xavfsizlik sozlamalari dalili](#windows-xavfsizlik-sozlamalari-dalilini-import-qilish-win-20-21-29-30)) | UAC konfiguratsiyasi, administrator so‘rovi siyosati, taqdim etilgan Secure Boot holati, lokal parol siyosati (WIN-13), qo‘llangan GPO (WIN-20), audit siyosati (WIN-21), LAPS atributi (WIN-29) va zaxira (WIN-30) |
| `linux` | `appArmorEnabled` mantiqiy qiymat, `appArmorEnforceProfiles` va `appArmorComplainProfiles` uchun 0–1 000 000 oralig‘idagi butun son; ixtiyoriy `backup` obyekti: `tool` (64 belgigacha), `lastSuccessfulBackupUtc` va `collectedAtUtc` (Z yoki siljish bilan vaqt; oxirgi zaxira dalil olinishidan keyin bo‘lmasligi kerak) | AppArmor yoqilganligi va profil rejimlarining umumiy soni; `LNX-18` uchun zaxira yoshi (operator dalili, tiklash sinovi tekshirilmaydi). Zaxira yoshi `linuxPolicy.backupMaxAgeDays` bilan baholanadi ([Linux tashkilot siyosati](#linux-tashkilot-siyosati)) |
| `activeDirectory` | Ta’riflar to‘liqligi uchun `complete`, 100 tagacha anonim `policies`. Minimal uzunlik uchun 0–255, tarix uchun 0–1024, bloklash chegarasi uchun 0–65535 va ikki mantiqiy sozlama. Ixtiyoriy `gpos` (100 tagacha): har birida `name`, `gptTmplInf` (GptTmpl.inf matni, 65 536 belgigacha), `registryPol` va `userRegistryPol` (Registry.pol, base64, 200 000 belgigacha) | Taqdim etilgan maxsus parol siyosati ta’riflari; `gpos` uchun `AD-GPO-*` natijalari: faqat belgilangan sozlamalar o‘qiladi, boshqa qatorlar tashlanadi; **GPO e’loni** (SYSVOL o‘qilmaydi, kimga tatbiq etilishi hisoblanmaydi, amaldagi sozlama emas); `complete: true` va ziddiyatsiz to‘liq e’londagina `pass` (LDAP imzolash va firewall), aniq zaif e’lon `finding`, e’lon qilinmagan yoki shikastlangan fayl `not_checked` |

Faqat ruxsat etilgan, yaroqli qiymatlar saqlanadi. Yetishmagan nazorat `not_checked` bo‘ladi. Qurilma yozuvi takrorlansa, uning konfiguratsiyasi baholanmaydi. `assessment` fayldagi dalilga chiqarilgan bahoni, `evidence.provenance` esa fayl nomi, qator raqami va SHA-256 qiymatini bildiradi. Natijalar **Auditlar → Qurilma tafsilotlari** va texnik hisobotda ko‘rinadi. Ushbu format inventarning jonli kuzatuvlariga va muvofiqlik foiziga qo‘shilmaydi. AD bo‘yicha baho siyosat ta’riflariga tegishli. Hisobga amalda tatbiq etilgan siyosat uchun alohida dalil kerak.

## Active Directory katalogi (AD-001…AD-044)

AD hisobi bilan audit faqat aniqlangan domen va scope ichidagi domen kontrollerida ishlaydi; aks holda AD nazoratlari `not_checked` bo‘ladi va umumiy audit davom etadi. Kollektor tekshirilgan LDAPS ulanishida (ishonchli sertifikat, kutilgan host nomi) faqat o‘qiydigan qidiruvlarni bajaradi: sahifalab, aliaslarga ergashmasdan (`DEREF_NEVER`), yo‘naltirishlarsiz, `ad_reader.py` dagi ruxsat etilgan atributlar ro‘yxati bilan; qatorlar soni, so‘rovlar soni va muddat chegaralangan, audit to‘xtatilsa o‘qish to‘xtaydi. Chegaraga yetgan ro‘yxat kesilgan hisoblanadi va to‘liq deb olinmaydi. Katalog o‘tishining umumiy muddati audit so‘rovidagi `collectorTimeoutMs` qiymatiga teng (standart 15 soniya, eng ko‘pi 60 soniya); katta katalog shu muddatga sig‘masa ro‘yxat kesilgan hisoblanadi, taxmin qilinmaydi va kerak bo‘lsa audit uzoqroq muddat bilan qayta ishga tushiriladi. Parol, xesh, LAPS, gMSA parol va kalit atributlari (`unicodePwd`, `ms-Mcs-AdmPwd`, `msLAPS-*`, `supplementalCredentials`, `msDS-ManagedPassword` va boshqalar) so‘ralmaydi: ro‘yxatda yo‘q, filtrda ham ishlatilmaydi. Hech qanday yozish, o‘zgartirish yoki parol tanlash so‘rovi yuborilmaydi.

Oddiy domen hisobi katalog o‘qishi uchun yetarli. Domain Admin ixtiyoriy va faqat ADga tegishli (TZ 8.1). **Domain Admin paroli standart holda saqlanmaydi:** `POST /api/vault` da `domainAdmin: true` hisob uchun parol shifrlangan omborga yozilmaydi, faqat server jarayonining xotirasida turadi (`SESSION_SECRET_SECONDS` = 3600, ya’ni taxminan 1 soat; audit tugagach yoki hisob o‘chirilganda ham unutiladi) va diskka, omborga, snapshotga, eksportga, hisobotga yoki jurnalga tushmaydi. Ombor yozuvida faqat sirsiz maydonlar qoladi; javob `savePassword: false`, `passwordStorage: "session"` va `hasPassword` (xotirada parol bor-yo‘qligi) beradi. Dastur qayta ishga tushsa yoki muddat tugasa `hasPassword` `false` bo‘ladi va hisob parolsiz hisoblanadi (AD o‘qishi `not_checked`/`permission_denied`): parolni qayta kiriting. Hisoblar omborida hisobni tahrirlash oynasi yo‘q: muddati tugagan sessiya parolini yangilash uchun hisobni o‘chirib, qayta qo‘shing (API da mavjud `id` bilan `POST /api/vault` parolni yangilaydi). Parolni shifrlangan omborda saqlash faqat Domain Admin hisobida va faqat aniq `savePassword: true` bilan tanlanadi (standart `false`); u holda `passwordStorage: "vault"` va parol boshqa hisoblar kabi shifrlangan omborda qoladi. `savePassword` mantiqiy bo‘lmasa yoki `domainAdmin` bo‘lmagan hisobga berilsa, hamda `savePassword: true` bilan parol berilmasa `400`. **Eski yozuvlar:** bu belgi qo‘shilgunga qadar saqlangan Domain Admin yozuvida `savePassword` maydoni va shifrlangan ombordagi parol bor; bunday yozuv xotiradagi emas, omborda saqlangan hisoblanadi (`passwordStorage: "vault"`, `hasPassword: true`), auditlar uning parolini ishlatishda davom etadi va uni tahrirlash parolni o‘chirmaydi (tahrirda `savePassword` yuborilmasa belgi `true` qilib qo‘yiladi va hodisa jurnaliga `legacySavedPassword: true` yoziladi). Parol xotiraga faqat aniq `savePassword: false` yuborilganda o‘tadi; parolsiz eski yozuv va oddiy hisobdan Domain Admin ga aylantirilgan yozuv yangi standartga (faqat xotira) bo‘ysunadi. Sozlamalar → Hisoblar ombori → Hisob qo‘shish oynasida bu «Domain Admin hisobi · ixtiyoriy» va undan keyingi, standart o‘chiq «Domain Admin parolini shifrlangan omborda saqlash · ixtiyoriy» belgilari; jadvalning «Maxfiy qiymat» ustuni parol qayerda turganini («Parol sessiyada (faqat xotirada)», «Parol shifrlangan omborda saqlangan») yoki muddati tugaganini aytadi. `POST /api/vault` da `kind: "ad"` hisobi `advanced` (mantiqiy, standart `true`) maydonini qabul qiladi: `false` bo‘lsa katalog o‘qilmaydi va katalogga tayangan AD nazoratlari (`AD-001…AD-032`, `AD-035`, `AD-039`, `AD-040`, `AD-042`) `not_checked` bo‘ladi. `advanced` boshqa turdagi hisobga berilsa yoki mantiqiy bo‘lmasa `400`. Sozlamalar → Hisoblar oynasida bu «Katalogni o‘qish» belgisi; o‘chirilgan hisob ro‘yxatda «katalog o‘qilmaydi» deb belgilanadi.

Xom bo‘limlar `AD-DIR-*` tekshiruvlari (`evidence.method = ldaps_directory`) sifatida saqlanadi. Har bir `AD-*` nazorat shulardan hosila natija beradi (`evidence.method = ad_control_analysis`, `port = 0`); `evidence.details.sources` manba bo‘limlarini SHA-256 bilan ko‘rsatadi. Manba aniq bitta, to‘g‘ri usulli va to‘liq o‘qilgan bo‘lsagina ishlatiladi. Bo‘lim yo‘q, ruxsatsiz, kesilgan, takroriy, buzilgan yoki bo‘sh javobli bo‘lsa nazorat `not_checked`, `permission_denied` yoki `error` bo‘ladi va `pass` bermaydi; kesilgan ro‘yxatda topilgan buzilish esa `finding` bo‘lib qoladi va ro‘yxat to‘liq emasligi aytiladi.

**Bo‘sh javob «yo‘q» degani emas.** Katalogda doim bo‘ladigan obyektlar (domen, RootDSE, saytlar, domen kontrollerlari, foydalanuvchi, kompyuter, OU, Domain Admins va Administrators a’zolari) uchun bo‘sh yoki o‘qib bo‘lmaydigan javob «o‘qilmadi» deb olinadi: tegishli `AD-DIR-*` bo‘limi `not_checked` bo‘ladi (`complete: false`) va unga tayanuvchi nazorat `pass` bermaydi (masalan, hech qanday hisob qaytmasa `AD-016`, `AD-017`, `AD-019`, `AD-020`, `AD-022`; OU qaytmasa `AD-023`). Bo‘sh bo‘lishi mumkin bo‘lgan yagona ro‘yxat — trustlar: «trust yo‘q» (`AD-006` `pass`) faqat `CN=System` konteyneri o‘qilgandan keyin aytiladi. Saqlangan dalil qo‘lda «to‘liq, bo‘sh» qilib o‘zgartirilsa ham nazorat shu qoidani qayta tekshiradi.

**Imtiyozli guruhlar.** Ro‘yxatda Domain, Enterprise va Schema Admins, Administrators, hisob, server, zaxira va chop etish operatorlari, Group Policy Creator Owners hamda DnsAdmins (nomi bo‘yicha), Key Admins (RID 526) va Enterprise Key Admins (RID 527, forest ildizi) bor. Oxirgi uchtasi har bir domenda bo‘lmaydi (DnsAdmins DNS roli, Key Admins Windows Server 2016 sxemasi bilan paydo bo‘ladi). Ular topilmasa bo‘lim to‘liq qoladi va guruh `absent` deb belgilanadi, lekin imtiyozli hisoblarni qamrab oluvchi nazoratlar (`AD-011`, `AD-015`, `AD-018`, `AD-021`, `AD-024`) va tegishli siyosat qadamlari `pass` bermaydi: natijada o‘qilmagan guruhlar nomi (`unreadGroups`) ko‘rsatiladi. Ruxsatsiz yoki kesilgan guruh bo‘sh guruh deb olinmaydi; Domain Admins va Administrators a’zosiz qaytsa, bu ham «o‘qilmadi».

**Bo‘sh guruh isboti.** Boshqa guruhning (masalan, Schema Admins yoki Enterprise Admins) bo‘sh a’zolik ro‘yxati, odatiy va tavsiya etilgan holat, «guruh bo‘sh» deb faqat shu o‘qishda Domain Admins yoki Administrators a’zolari `memberOf` qidiruvi bilan qaytgan bo‘lsagina olinadi (`membershipProven`, `ad_directory.membership_proven`). Hech qanday a’zolik qaytmagan o‘qishda hamma guruh «o‘qilmagan» bo‘ladi va bo‘sh tasdiqlangan ro‘yxat (`[]`) ham `AD-012`…`AD-014` ga `pass` bermaydi. Nazorat va siyosat bu qoidani saqlangan dalilda qayta tekshiradi; `AD-012`…`AD-014` uchun `pass` imtiyozli guruhlar bo‘limi to‘liq o‘qilganda (`sectionComplete`) beriladi, ro‘yxatda yo‘q hisob esa baribir `finding`.

**Forest ildizi guruhlari.** Enterprise Admins, Schema Admins va Enterprise Key Admins forest ildiz domenida bo‘ladi: bola domen kontrolleri orqali ular o‘qilmaydi (`notReadableHere`), `AD-013` va `AD-014` `not_checked` bo‘ladi. Barcha imtiyozli guruhlarga tayanuvchi nazoratlar (`AD-011`, `AD-015`, `AD-018`, `AD-021`, `AD-024`) va ularning siyosat qadamlari bunda hech qachon `pass` bermaydi: natija `observed` bo‘lib, o‘qilmagan guruhlar nomi ko‘rsatiladi; o‘qilgan guruhlarda topilgan buzilish esa baribir `finding`. Imtiyozli hisoblar soni (Active Directory oynasi) «O‘qilmadi» bo‘ladi va `adminCount` qoldiq nomzodlari nomlanmaydi, chunki ular o‘qilmagan guruhda bo‘lishi mumkin. Bu guruhlar forest ildiz domen kontrolleri audit qilinganda alohida o‘qiladi.

**Atamalar.** Nazorat holati `not_checked` interfeysda «Tekshirilmagan», Active Directory oynasidagi son esa «O‘qilmadi» deb yoziladi. Ikkalasi ham «dalil yo‘q» degani: nol ham, `pass` ham emas.

| Nazorat | Manba | Natija |
|---|---|---|
| `AD-001` | Domen, RootDSE, forest bo‘limlari, saytlar, DC hisoblari | Domen, NetBIOS, forest ildizi, saytlar, DC va global katalog soni `observed` |
| `AD-002` | RootDSE | Domen, forest va kontroller darajasi nomi bilan `observed`; `minDomainLevel`, `minForestLevel` bilan `pass` yoki `finding` |
| `AD-003` | DC hisoblari va katalog xizmati yozuvlari | Ro‘yxat `observed`; ikki manba mos kelmasa `tentative`; `approvedDomainControllers` bilan ro‘yxatda yo‘q DC `finding` |
| `AD-004` | FSMO rol egalari, saytlar | Hamma rol mavjud DCda `pass`; mavjud bo‘lmagan DCga ko‘rsatsa `finding`; saytlar o‘qilmasa `observed` |
| `AD-005` | DC hisoblari, imzolangan oflayn hayotiy sikl bazasi | Muddati tugagan OT `finding`; hammasi muddat ichida `pass`; baza yoki yozuv bo‘lmasa `observed` yoki `not_checked` |
| `AD-006` | Trust obyektlari | Chiquvchi yoki ikki tomonlama tashqi trustda SID filtrlanmagan yoki eski trust `finding` (faqat kiruvchi trustda, bu domen ishonilgan tomon bo‘lganda, SID filtrlash qo‘llanmaydi: topilma emas); trust yo‘q `pass` (faqat `CN=System` o‘qilgandan keyin); aks holda `observed`; forest trustda SID filtrlash aniq o‘qilmaydi; `approvedTrusts` bilan ro‘yxatda yo‘q trust `finding` |
| `AD-007` | Javob bergan DCning kiruvchi replikatsiya sheriklari (domen, konfiguratsiya va sxema nomlar konteksti bo‘yicha) | Xato yoki 24 soatdan eski muvaffaqiyat `finding`; toza bo‘lsa faqat shu DC uchun `pass`; biror nomlar kontekstidan sheriklar qaytmasa yoki oxirgi muvaffaqiyat vaqti aniqlanmasa `observed`; hech qaysi sherik qaytmasa `not_checked`; bitta nusxa `not_applicable` |
| `AD-008` | AD-integratsiyalangan DNS zonalari | Xavfsiz bo‘lmagan dinamik yangilash `finding`; hammasi xavfsiz `pass`; rejim o‘qilmasa `observed` |
| `AD-009` | Shu qurilmaning `WIN-31` natijasi | Windows natijasi bo‘lsa undan olinadi va havola qilinadi; bo‘lmasa `not_checked`; PDC emulatori NT5DS dan sinxronlansa `pass` emas, `observed` |
| `AD-010` | Shu qurilmaning `WIN-03` natijasi | `AD-009` kabi |
| `AD-011` | Imtiyozli guruhlar (DnsAdmins, Key Admins va Enterprise Key Admins ham), `adminCount` | Hamma hisobni qamrab oluvchi a’zo `finding`; aks holda `observed` (topilmagan, o‘qilmagan yoki bola domen orqali o‘qib bo‘lmaydigan guruhlar nomi bilan); `approvedPrivileged` va `maxPrivilegedAccounts` bilan baholanadi: ro‘yxatdan tashqari hisob yoki chegaradan ortiq son `finding`, o‘qilmagan guruh yoki forest ildizi guruhi bo‘lsa `pass` yo‘q |
| `AD-012`, `AD-013`, `AD-014` | Domain, Enterprise va Schema Admins a’zolari (ichma-ich) | Keng qamrovli a’zo `finding`; aks holda `observed`; `approvedPrivileged` bilan ro‘yxatda yo‘q hisob `finding`, `pass` esa bo‘lim to‘liq o‘qilganda va bo‘sh ro‘yxat isbotlanganda. Forest ildizidagi guruhlar bola domen orqali o‘qilmaydi: `not_checked` |
| `AD-015` | Imtiyozli guruhlarning ichma-ich a’zoligi | Zanjirlar oddiy ro‘yxat ko‘rinishida `observed`; ro‘yxatda yo‘q bilvosita hisob `finding`; o‘qilmagan yoki bola domen orqali o‘qib bo‘lmaydigan guruh bo‘lsa `pass` yo‘q |
| `AD-016`, `AD-017` | Foydalanuvchi va kompyuter hisoblari | Faol bo‘lmaslik jamlanmasi (30…730 kun) `observed`; `inactiveUserDays` va `inactiveComputerDays` bilan `pass` yoki `finding`. Hisob qaytmasa (katalogda hisob doim bor), ro‘yxat kesilgan yoki faolligi aniqlanmagan hisob bor bo‘lsa `pass` yo‘q. `lastLogonTimestamp` 14 kungacha kechikadi: 30 kundan kam muddat baholanmaydi |
| `AD-018` | Imtiyozli foydalanuvchilarning oxirgi kirishi | `observed`; `inactiveAdminDays` bilan `pass` yoki `finding`; o‘qilmagan yoki bola domen orqali o‘qib bo‘lmaydigan guruh bo‘lsa `pass` yo‘q |
| `AD-019` | `userAccountControl` bayrog‘i | Muddati cheklanmagan parol `finding` (imtiyozli bo‘lsa jiddiyroq); to‘liq o‘qilgan, bo‘sh bo‘lmagan va holati aniqlanmagan hisobsiz ro‘yxatda `pass` |
| `AD-020` | Hisob bayroqlari va delegatsiya atributlari | Parol talab qilinmasligi, qaytariladigan shifr, faqat DES, oldindan autentifikatsiyasiz Kerberos, cheklanmagan delegatsiya va DCga delegatsiya `finding`; DCga delegatsiya har bir hisob uchun kontrollerlar nomlari bilan o‘qish paytida aniq solishtiriladi (namuna emas); DC ro‘yxati o‘qilmagan, delegatsiya manzillari qisqartirilgan yoki hisob qaytmagan bo‘lsa `pass` yo‘q |
| `AD-021` | Imtiyozli guruhlar, SPN bor hisoblar | Imtiyozli xizmat hisobi bo‘lmasa va hamma imtiyozli guruh o‘qilgan bo‘lsa `pass`; bo‘lsa `observed`, `approvedPrivileged` bilan ro‘yxatda yo‘q hisob `finding`; o‘qilmagan yoki bola domen orqali o‘qib bo‘lmaydigan guruh bo‘lsa `pass` yo‘q |
| `AD-022` | Ko‘rinadigan nom, xodim raqami, DNS nomi, hech kirilmagan eski hisoblar | Nomzod `tentative` (qo‘lda tasdiqlanadi); to‘liq o‘qilgan, bo‘sh bo‘lmagan va nomzodsiz `pass`; takrorlanish kuzatuvi 60 000 ta alohida nom bilan cheklanadi, chegaraga yetilsa `pass` yo‘q va chegara aytiladi |
| `AD-023` | OU xavfsizlik deskriptorining DACL qismi | Hamma uchun yozish huquqi `finding`; aks holda `observed`; `approvedDelegates` bilan ro‘yxatda yo‘q vakil `finding`; deskriptor o‘qilmasa `not_checked`. Faqat aniq (meros bo‘lmagan) ruxsat beruvchi yozuvlar |
| `AD-024` | Imtiyozli hisoblar va OU delegatsiyalari | Ro‘yxat bo‘lmasa `observed`; `approvedPrivileged` va `approvedDelegates` bilan ro‘yxatda yo‘q hisob yoki vakil `finding`; `approvedDelegates` berilgan bo‘lsa delegatsiya o‘qilmagan, kesilgan yoki ruxsatsiz bo‘lganda, shuningdek o‘qilmagan imtiyozli guruh yoki bola domen orqali o‘qib bo‘lmaydigan forest ildizi guruhi bo‘lsa `pass` yo‘q (`observed`) |

### Siyosatlar va himoya nazoratlari (AD-025…AD-044)

Yangi xom bo‘limlar (`evidence.method = ldaps_directory`, `ad_security_read.py`) ham faqat o‘qiydi, ruxsat etilgan atributlar bilan sahifalaydi va ruxsatsiz, kesilgan, buzilgan yoki bo‘sh javobni «o‘qilmadi» deb belgilaydi: `AD-DIR-PSO` (Password Settings Container va imtiyozli hisoblar uchun `msDS-ResultantPSO`), `AD-DIR-KERBEROS` (krbtgt, domen kontrollerlari va SPN li xizmat hisoblarining `msDS-SupportedEncryptionTypes`), `AD-DIR-ADCS` (`pKIEnrollmentService`, sertifikat shablonlari, bayroqlari, EKU va DACL), `AD-DIR-LAPS` (sxema) va kompyuter bo‘limidagi LAPS muddat vaqt tamg‘alari, `AD-DIR-GPO` (`groupPolicyContainer` va `gPLink`). LAPS parol atributlari (`ms-Mcs-AdmPwd`, `msLAPS-Password`, `msLAPS-EncryptedPassword` va boshqalar) ruxsat ro‘yxatida yo‘q va hech qachon so‘ralmaydi. Domen kontrollerining o‘z sozlamalari WinRM HTTPS orqali beshinchi, o‘zgarmas va faqat o‘qiydigan o‘tishdan (`WIN-DCSETTINGS`, `evidence.method = winrm_https_cim`, `query = dcSettings`) olinadi: Netlogon, NTDS, LSA/MSV1_0 va Point and Print kalitlarining belgilangan `HKLM` qiymatlari, faqat `DomainRole` 4 yoki 5 bo‘lganda. Qiymat holati `value`, `unset`, `denied` yoki `unknown`: belgilanmagan qiymat xavfsiz deb olinmaydi.

Tashkilot mezoni bo‘lmasa qiymatlar faqat `observed`. Ekspluatatsiya, Netlogon autentifikatsiyasi, Kerberos bileti, sertifikat so‘rovi va LAPS parolini o‘qish hech qaerda bajarilmaydi.

| Nazorat | Manba | Natija |
|---|---|---|
| `AD-025`, `AD-027`, `AD-029` | Domen siyosati (`minPwdLength`, `pwdHistoryLength`, `lockoutThreshold`) va `AD-DIR-PSO` | `adPasswordLengthMin`, `adPasswordHistoryMin`, `adLockoutThresholdMax` (platforma chegaralari) bilan: domen yoki hisobga tatbiq etilgan PSO mezonga mos kelmasa `finding`, to‘liq o‘qilgan va mos bo‘lsa `pass`; mezon yoki PSO o‘qilmasa `observed` |
| `AD-026` | `pwdProperties` murakkablik biti va PSO lar | O‘chirilgan (domen yoki tatbiq etilgan PSO) `finding`; domen va hamma PSO o‘qilgan va yoqilgan bo‘lsa `pass`; PSO o‘qilmasa `observed` |
| `AD-028`, `AD-030` | `maxPwdAge`, `minPwdAge`, `lockoutDuration` va PSO lar | `maxPasswordAgeDays`, `minPasswordAgeDays`, `lockoutDurationMinutes` bilan `finding` yoki `pass`; «hech qachon tugamaydi» eng uzun muddatdan tashqari; bloklash chegarasi 0 bo‘lsa muddat solishtirilmaydi (`observed`); mezon bo‘lmasa `observed`. Hisoblarga tatbiq etilgan biror PSO ning eng uzun yoki eng qisqa parol muddati (AD-028), bloklash chegarasi yoki muddati (AD-030) o‘qilmagan bo‘lsa solishtirib bo‘lmaydi: natija `observed`, `pass` emas va o‘qilmagan qiymat asosida `finding` ham yozilmaydi; hech kimga tatbiq etilmagan PSO hisobga olinmaydi |
| `AD-031` | `AD-DIR-PSO` | PSO lar (ustuvorlik, qiymatlar, tatbiq soni) va imtiyozli hisoblarning amaldagi PSO si `observed`; tatbiq etilgan PSO tashkilot mezonidan zaif bo‘lsa `finding`; konteyner o‘qilmasa `not_checked`/`permission_denied`, «PSO yo‘q» faqat konteyner o‘qilganda. `msDS-PSOAppliesTo` javobda bo‘lmasa PSO hech kimga tatbiq etilmagan (0 ta obyekt) hisoblanadi va qiymatlari zaiflik sifatida sanalmaydi; LDAP javobi «belgilanmagan» bilan «hisobga ko‘rinmaydi» ni farqlamaydi, shu sababli bunday PSO jadvalda «0 ta obyektga» deb ko‘rsatiladi. Oflayn `AD-FGPP-*` natijasi alohida e’lon |
| `AD-032` | Domen siyosati, PSO lar, hisob bayroqlari | Birortasida qaytariladigan shifrlash yoqilgan `finding`; domen siyosati, har bir PSO (qiymati o‘qilgan, mantiqiy qiymat bo‘lishi shart) va foydalanuvchi hamda kompyuter hisob bayroqlari to‘liq o‘qilgan va yoqilmagan bo‘lsagina `pass`; o‘qilmagan qism yoki qiymati o‘qilmagan PSO (`psosUnknown`) bo‘lsa `observed` |
| `AD-033` | `WIN-DCSETTINGS` (`FullSecureChannelProtection`) | 0 `finding` (ZeroLogon nomzodi); aks holda `observed`; hech qachon `pass`: yamoq isboti yo‘q, CVE-2020-1472 nomzod (`patchConfirmed: false`) |
| `AD-034` | Print Spooler xizmati (`WIN-SERVICES`), Point and Print qiymatlari | Xizmat yoqilgan `finding`; to‘xtagan va `Disabled` bo‘lsa `pass`; qolgan hollarda `observed`; CVE-2021-34527 nomzod, GPO e’loni alohida |
| `AD-035` | `AD-DIR-KERBEROS`, hisob bayroqlari | DES ruxsat etilgan yoki faqat RC4 kontroller/xizmat hisobi, `USE_DES_KEY_ONLY`, `DONT_REQ_PREAUTH` `finding`; `krbtgtMaxAgeDays` bilan eski krbtgt paroli `finding`; hech qachon `pass`; bilet so‘ralmaydi |
| `AD-036` | `WIN-DCSETTINGS`, `WIN-SETTINGS` (`LmCompatibilityLevel`) | Daraja 3 dan past yoki `lmCompatibilityMin` dan past `finding`; mezonga mos va ikkala reyestr javobi to‘liq (`listComplete`, `lmListComplete`: kesilmagan, takrorlanmagan, yaroqsiz yozuvsiz) bo‘lsagina `pass`; to‘liq bo‘lmagan javob yoki mezonsiz `observed` |
| `AD-037` | `WIN-DCSETTINGS` (`LDAPServerIntegrity`, `LdapEnforceChannelBinding`) | Imzo majburiy emas yoki kanal bog‘lash o‘chirilgan `finding` (aniq zaif qiymat to‘liq bo‘lmagan javobda ham haqiqat); ikkalasi 2 bo‘lsa va reyestr javobi to‘liq (`registry.complete`) bo‘lsagina `pass`; to‘liq bo‘lmagan javob, belgilanmagan yoki yaroqsiz qiymat `observed`/`not_checked` |
| `AD-038` | `WIN-SMB1`, `WIN-SMB-SIGNING` | SMBv1 yoqilgan yoki imzo majburiy emas `finding`; ikkalasi to‘g‘ri `pass`; Windows natijasi yo‘q `not_checked` |
| `AD-039` | `AD-DIR-ADCS` | ESC1-ESC4 uslubidagi nomzod `tentative` (bayroq va DACL dan; sertifikat so‘ralmaydi); nomzodsiz `observed`; baholanmagan shablon bo‘lsa «nomzod yo‘q» deyilmaydi; hech qachon `pass` |
| `AD-040` | LAPS sxemasi va kompyuter muddat vaqt tamg‘alari | Qamrov foizi `observed`; `lapsCoverageMinPercent` bilan `finding` yoki `pass`; sxema yo‘q yoki atribut o‘qilmasa `observed`/`not_checked`; operatsion tizimi noma’lum (`osUnknown`) yoki Windows bo‘lmagan (`otherOs`) kompyuterlar qamrovga kirmaydi va natija matnida soni ko‘rsatiladi: operatsion tizimi noma’lum kompyuter bo‘lsa mezonga mos foiz ham `pass` bermaydi (`observed`); parol atributlari so‘ralmaydi |
| `AD-041` | `WIN-28` | Credential Guard holati `observed` (havola); `WIN-28` yo‘q bo‘lsa `not_checked` |
| `AD-042` | `AD-DIR-GPO` | GPO obyektlari va ulanishlari `observed`; mavjud bo‘lmagan GPO ga ulanish `finding`; `requiredGpos` bilan yo‘q yoki ulanmagan GPO `finding`, hammasi bor `pass` (ichidagi sozlamalar emas) |
| `AD-043` | Oflayn import (`activeDirectory.gpos`) | Jonli auditda doim `not_checked` (SYSVOL o‘qilmaydi); import natijalari `AD-GPO-*` «GPO e’loni» (amaldagi sozlama emas) |
| `AD-044` | `WIN-DCSETTINGS`, `WIN-21` | `DsrmAdminLogonBehavior=2` `finding`; aks holda `observed` (NTDS/SYSVOL yo‘llari, Security jurnali o‘lchami); hech qachon `pass` |

OU delegatsiyasi (`AD-023`) faqat `nTSecurityDescriptor` ni faqat DACL bayrog‘i bilan (SD flags boshqaruvi) o‘qishga ruxsat bo‘lsa baholanadi; ruxsat bo‘lmasa nazorat `not_checked` («Tekshirilmagan») bo‘lib qoladi. Saqlangan delegatsiya qatorlarida SID bilan birga vakil nomi ham ko‘rsatiladi.

### Active Directory tashkilot siyosati

Administrator **Sozlamalar → Siyosat va mezonlar → Audit siyosati → Active Directory siyosati · ixtiyoriy** bo‘limida yoki `PUT /api/policy` orqali ixtiyoriy `adPolicy` obyektini beradi. Xizmat uni saqlashdan oldin tekshiradi (noma’lum maydon, takroriy yoki yaroqsiz yozuv, oraliqdan tashqari son `400` beradi). Siyosat `analysis.enrich` ichida audit natijasi har safar saqlanayotganda (har bir nuqtada) nusxaga tatbiq etiladi; saqlangan dalil o‘zgarmaydi, natijada siyosat versiyasi (`policyCriterion`) yoziladi va siyosat keyin o‘zgarsa saqlangan audit qayta baholanmaydi. Siyosat bo‘lmasa yoki maydon bo‘sh bo‘lsa, nazorat `observed` bo‘lib qoladi: administrator guruhiga a’zolikning o‘zi topilma emas. Siyosat bosqichi kutilmagan shakldagi hosila dalilga (buzilgan, hash qayta hisoblangan) duch kelsa, shu bosqichning nazorati `not_checked` bo‘ladi, bosqich qo‘shgan topilma qaytariladi va natijani o‘qishga xalaqit bermaydi. Dalil xeshi mos kelmasa, nazorat jonli `observed` bo‘lmasa, import yoki demo natija bo‘lsa siyosat qo‘llanmaydi. Siyosat topilmalari `AD-POLICY-*` kodi bilan yoziladi.

```json
{"adPolicy": {"minDomainLevel": 7, "minForestLevel": 7,
  "approvedDomainControllers": ["dc01.corp.example.test"],
  "approvedTrusts": ["partner.example.test"],
  "approvedPrivileged": {"domainAdmins": ["Administrator", "CORP\\it.admin"], "enterpriseAdmins": [], "builtin": ["Administrator"]},
  "approvedDelegates": ["Helpdesk"],
  "inactiveUserDays": 90, "inactiveComputerDays": 180, "inactiveAdminDays": 60, "maxPrivilegedAccounts": 10,
  "maxPasswordAgeDays": 365, "minPasswordAgeDays": 1, "lockoutDurationMinutes": 15, "krbtgtMaxAgeDays": 180,
  "lmCompatibilityMin": 5, "lapsCoverageMinPercent": 95, "requiredGpos": ["Default Domain Policy"]}}
```

| Maydon | Qiymat | Nazorat |
|---|---|---|
| `minDomainLevel`, `minForestLevel` | 0–10 (`domainFunctionality` raqamlari) | `AD-002` |
| `approvedDomainControllers` | 200 tagacha DNS yoki qisqa nom | `AD-003` |
| `approvedTrusts` | 200 tagacha sherik domen yoki NetBIOS nomi | `AD-006` |
| `approvedPrivileged` | `domainAdmins`, `enterpriseAdmins`, `schemaAdmins`, `builtin`, `any` kalitlari; har biri 500 tagacha `name`, `DOMAIN\name` yoki SID. Mavjud, lekin bo‘sh ro‘yxat hech kimni tasdiqlamaydi; kalit bo‘lmasa shu guruh baholanmaydi | `AD-011…AD-015`, `AD-021`, `AD-024` |
| `approvedDelegates` | 500 tagacha hisob yoki guruh | `AD-023`, `AD-024` |
| `inactiveUserDays`, `inactiveComputerDays` | 30, 45, 60, 90, 120, 180, 270, 365 yoki 730 | `AD-016`, `AD-017` |
| `inactiveAdminDays` | 30–3650 | `AD-018` |
| `maxPrivilegedAccounts` | 1–10000 | `AD-011` |
| `maxPasswordAgeDays` | 1–3650 kun; «hech qachon tugamaydi» undan tashqari | `AD-028`, `AD-031` |
| `minPasswordAgeDays` | 1–998 kun | `AD-028`, `AD-031` |
| `lockoutDurationMinutes` | 1–99999 daqiqa; faqat administrator ochadigan blok mos | `AD-030`, `AD-031` |
| `krbtgtMaxAgeDays` | 30–3650 kun | `AD-035` |
| `lmCompatibilityMin` | 0–5 | `AD-036` |
| `lapsCoverageMinPercent` | 1–100 (foiz) | `AD-040` |
| `requiredGpos` | 200 tagacha GPO nomi | `AD-042` |

Parol uzunligi, tarixi va bloklash chegarasi uchun mavjud `platformThresholds` (`adPasswordLengthMin`, `adPasswordHistoryMin`, `adLockoutThresholdMax`) ishlatiladi. Mezon berilmagan nazorat faqat kuzatuv beradi.

`DOMAIN\name` yozuvi faqat auditdan o‘tgan domenga mos keladi (NetBIOS nomi `AD-001` dan olinadi); oddiy `name` shu nomdagi istalgan hisobga mos keladi. Oxirgi kirish vaqti `lastLogonTimestamp` dan olinadi, u 14 kungacha kechikadi: haqiqiy oxirgi kirish saqlangan qiymatdan yangiroq bo‘lishi mumkin, shu sababli chegaraga 14 kundan yaqin hisob faol bo‘lmagan deb ortiqcha sanalishi mumkin (aksincha emas) va 30 kundan kam muddat qabul qilinmaydi. `DnsAdmins`, `Key Admins` va `Enterprise Key Admins` uchun alohida kalit yo‘q: ular faqat `any` ro‘yxati bilan baholanadi (`any` yo‘q bo‘lsa, ularda a’zo bo‘lganda a’zolar solishtirilmaydi va nazorat `pass` bermaydi).

### Active Directory statistikasi

Qurilma yozuvida `inventory.activeDirectory` obyekti Active Directory oynasi uchun sanalgan sonlarni beradi: `domain`, `forestRoot`, `domainControllers`, `sites`, `trusts`, `users`, `enabledUsers`, `computers`, `groups`, `serviceAccounts`, `privilegedAccounts` va `privilegedGroups`. Son faqat to‘liq o‘qilgan bo‘limdan sanaladi; bo‘lim o‘qilmagan, bo‘sh javobli yoki kesilgan bo‘lsa qiymat `null` va oynada «O‘qilmadi» ko‘rsatiladi, nol deb taxmin qilinmaydi. Statistika hisoblanmasa ham (buzilgan dalil) qurilma natijasi va boshqa nazoratlar saqlanadi. Obyekt faqat katalog o‘qilgan qurilmada bo‘ladi va import qilingan yoki demo qurilmada yo‘q.

## Windows nazoratlari (WIN-02…WIN-17)

Windows qurilmasi WinRM HTTPS orqali o‘qilganda kollektor ikkita doimiy PowerShell skriptini ketma-ket bajaradi (undan keyin WIN-18…33 uchun yana ikkitasi: [Windows xavfsizlik sozlamalari nazoratlari](#windows-xavfsizlik-sozlamalari-nazoratlari-win-18win-33)). Birinchi skript OS, build, hotfix, Defender, firewall, SMB, BitLocker, lokal hisoblar, ulashuvlar va xizmatlarni o‘qiydi. Ikkinchi skript (`windows_extended`) faqat o‘qiydi: `StdRegProv` orqali ruxsat etilgan `HKLM` kalitlari (ikkala `Uninstall` bo‘limi va Terminal Server), `Win32_Group` va `Win32_GroupUser`, ulashuvlarning xavfsizlik deskriptori, Security Center `AntiVirusProduct`, `Win32_NetworkLoginProfile`. `Win32_Product` ishlatilmaydi, hech qanday o‘zgartiruvchi cmdlet yoki metod yo‘q, qatorlar soni va muddat chegaralangan. Ikkinchi o‘tish bajarilmasa, birinchi o‘tish natijasi saqlanadi va cheklov hisobotda yoziladi. Parol xeshlari, BitLocker tiklash kalitlari va LAPS parollari o‘qilmaydi.

Har bir `WIN-*` nazorat saqlangan xom dalildan hosila natija beradi (`evidence.method = windows_control_analysis`); `evidence.details.sources` manba tekshiruvlarini SHA-256 bilan ko‘rsatadi. Manba yo‘q, muvaffaqiyatsiz, takrorlangan, kesilgan yoki yaroqsiz bo‘lsa natija `not_checked`, `permission_denied` yoki `error`; hech qachon `pass` emas.

| Nazorat | Manba | Natija |
|---|---|---|
| `WIN-02` | OS build va nomi, imzolangan `windows-lifecycle` yozuvi | Muddat tugagan bo‘lsa `finding`, tugamagan bo‘lsa `pass`; yozuv yo‘q bo‘lsa `not_checked` |
| `WIN-03` | Hotfix ro‘yxati, registry revizyasi (UBR), imzolangan `windows-updates` katalogi | Katalogdagi yetishmayotgan yangilanish `finding`; katalog yo‘q, 45 kundan eski yoki yangilanish tasdiqlanmagan bo‘lsa `pass` berilmaydi |
| `WIN-04` | `Uninstall` reyestri | Dasturlar soni va versiyalari `observed`; asosiy (64-bit) bo‘limdan birorta ham dastur o‘qilmagan, bo‘sh yoki kesilgan ro‘yxat `not_checked` (bo‘sh ro‘yxat bo‘sh qurilma emas); `windowsPolicy` bilan baholanadi, bo‘sh ro‘yxat hech qachon `pass` bo‘lmaydi; versiyasi reyestrda yo‘q dastur versiya talab qiladigan qoidaga (`Nom\|15`) nisbatan baholanmaydi va natijani `observed` qoldiradi |
| `WIN-05` | `WIN-04` dasturlari va imzolangan `windows-software` bog‘lanishi | Versiya mosligi faqat nomzod (`tentative`); to‘liq bo‘lmagan ro‘yxat solishtirilmaydi |
| `WIN-06` | Xizmatlar, Security Center, Defender yozuvi, imzolangan `security-product` ro‘yxati | Ishlayotgan antivirus `pass`, to‘xtagan `finding`, zid yoki noma’lum holat `observed` |
| `WIN-09` | `Sense` xizmati, imzolangan EDR xizmat va Security Center nomlari | `Sense` xizmati to‘xtagan va `StartMode=Auto` bo‘lsa, yoki imzolangan EDR xizmati/Security Center holati o‘chiq bo‘lsa `finding`. `Sense` to‘xtagan va `Manual`/`Disabled` bo‘lsa EDR hisoblanmaydi (Defender for Endpoint ulanmagan bo‘lishi mumkin), `StartMode` o‘qilmasa holat noaniq: `observed`, topilma yo‘q. Topilmasa yoki xizmatlar ro‘yxati to‘liq bo‘lmasa `observed` (yo‘qligining isboti emas) |
| `WIN-11` | Lokal Administrators guruhi a’zolari (SID bilan) | Everyone, Authenticated Users, Users, Guest, Domain Users `finding`; qolganlari `windowsPolicy` bilan; a’zosiz (bo‘sh) javob o‘qilmagan guruh sifatida `not_checked` |
| `WIN-12` | Lokal hisoblar va oxirgi kirish vaqti | `observed`; `windowsPolicy.inactiveAccountDays` bilan baholanadi |
| `WIN-13` | Jonli CIM orqali o‘qilmaydi | Jonli audit `not_checked`; `secedit` import dalili `windowsPolicy` bilan baholanadi |
| `WIN-15` | Ulashuvlarning xavfsizlik deskriptori | Everyone yoki Authenticated Users uchun Change, Full Control yoki yozish ruxsati (jumladan ichki yozuvlarni o‘chirish biti) `finding`; faqat ulashuv darajasi. Oddiy «ruxsat»/«rad etish»dan boshqa turdagi yozuv, o‘qilmagan, ruxsat ro‘yxati (DACL) qaytmagan (yo‘q va bo‘sh ro‘yxat farqlanmaydi) yoki rad etuvchi yozuvli ulashuv baholanmagan hisoblanadi va `pass` bermaydi |
| `WIN-17` | `fDenyTSConnections`, `UserAuthentication`, `SecurityLayer`, `MinEncryptionLevel` | RDP yoqilgan va NLA o‘chiq yoki qatlam/shifrlash zaif bo‘lsa `finding`. Qiymatlar o‘z oralig‘ida bo‘lishi kerak (0–1, 0–1, 0–2, 1–4); oraliqdan tashqari yoki o‘qib bo‘lmagan (reyestr xatosi, jumladan guruh siyosati) qiymat `not_checked`, `pass` bermaydi; ruxsat rad etilsa `permission_denied` |

Dasturlar ro‘yxati ko‘p bo‘lgan qurilmada ikkinchi o‘tishning vaqt chegarasi (`collectorTimeoutMs`, standart 15 soniya; ruxsat etilgani 1–60 soniya) yetmasligi mumkin. Bunda ro‘yxat kesilgan hisoblanadi va WIN-04 hamda WIN-05 `not_checked` bo‘ladi: to‘liq bo‘lmagan ro‘yxat bilan hech narsa baholanmaydi. Bunday qurilmalar uchun audit so‘rovida vaqt chegarasini oshiring. Real Windowsda ro‘yxat o‘qish tezligi hali sinalmagan.

Imzolangan yozuvlar OFFLINE_TRUST.md da: [Windows bilim yozuvlari](OFFLINE_TRUST.md#windows-bilim-yozuvlari-15-sxema). Audit boshlanishda pin qilingan paket dvigatelga `windows_knowledge` sifatida beriladi; paket yo‘q bo‘lsa WIN-02, 03, 05 va imzolangan ro‘yxatga bog‘liq qismlar `not_checked` bo‘ladi.

### Windows tashkilot siyosati

Administrator **Sozlamalar → Siyosat va mezonlar → Audit siyosati → Windows siyosati · ixtiyoriy** bo‘limida yoki `PUT /api/policy` orqali ixtiyoriy `windowsPolicy` obyektini beradi. Xizmat uni saqlashdan oldin tekshiradi (noma’lum maydon, takroriy yozuv, yaroqsiz qoida yoki oraliqdan tashqari son `400` beradi). Siyosat audit natijasi har safar saqlanayotganda (har bir nuqtada) va import paytida nusxaga tatbiq etiladi; saqlangan dalil o‘zgarmaydi, natijada siyosat versiyasi (`policyCriterion`) yoziladi va siyosat keyin o‘zgarsa saqlangan audit qayta baholanmaydi. Siyosat bo‘lmasa yoki maydon bo‘sh bo‘lsa, nazorat `observed` bo‘lib qoladi va `pass` bo‘lmaydi. Dalil xeshi mos kelmasa (saqlangandan keyin o‘zgartirilgan) siyosat qo‘llanmaydi.

| Maydon | Nazorat | Qabul qilinadigan qiymat |
|---|---|---|
| `deniedSoftware` | WIN-04: taqiqlangan dastur topilsa `O‘rta` topilma (`WIN-POLICY-SOFTWARE-DENIED`) | 500 tagacha qoida: `Nom`, `Nom*` (shu matn bilan boshlanadi) yoki `Nom\|versiya` (versiya yoki nuqta bilan ajratilgan boshlanish) |
| `allowedSoftware` | WIN-04: ro‘yxat berilsa, unda yo‘q dastur `Past` topilma (`WIN-POLICY-SOFTWARE-UNLISTED`) | 500 tagacha qoida, xuddi shu shaklda |
| `specialSoftware` | WIN-04: bitta qurilma uchun istisno | 500 tagacha `Qoida@qurilma` (host nomi yoki IP) |
| `allowedAdministrators` | WIN-11: ro‘yxatda yo‘q a’zo `O‘rta` topilma (`WIN-POLICY-ADMINISTRATORS`) | 200 tagacha hisob nomi, `DOMEN\nom` yoki SID |
| `inactiveAccountDays` | WIN-12: shundan uzoq kirmagan faol hisob `Past` topilma (`WIN-POLICY-INACTIVE-ACCOUNTS`) | 1–3650 kun |
| `passwordMinLength` | WIN-13: eng qisqa parol uzunligi | 1–128 belgi |
| `passwordMaxAgeDays` | WIN-13: parolning eng ko‘p amal qilish muddati | 1–999 kun |
| `passwordHistoryMin` | WIN-13: parol tarixi | 0–24 ta |
| `lockoutThresholdMax` | WIN-13: bloklash chegarasi | 1–999 urinish |
| `passwordComplexityRequired` | WIN-13: murakkablik talab qilinadi (faqat `true` qoida hisoblanadi) | `true` yoki `false` |

Qoida satrlari 128 belgigacha, nomlar katta-kichik harfga e’tiborsiz solishtiriladi. Audit dasturni o‘chirmaydi, hisobni yoki guruhni o‘zgartirmaydi.

### Lokal parol siyosatini import qilish (WIN-13)

Lokal parol siyosati jonli CIM orqali faqat o‘qish rejimida olinmaydi. Administrator qurilmada o‘zi `secedit /export` natijasini oladi va uning `[System Access]` qiymatlarini `arkon-platform-evidence-v1` faylining `windows.passwordPolicy` bo‘limiga yozadi (import tartibi yuqoridagi «Platforma konfiguratsiyasi dalilini import qilish» bo‘limida). Quyidagi qiymatlar format namunasi.

```json
{"ip": "192.0.2.10", "windows": {"passwordPolicy": {
  "minimumPasswordLength": 12, "maximumPasswordAge": 90, "minimumPasswordAge": 1,
  "passwordHistorySize": 12, "lockoutBadCount": 5, "passwordComplexity": 1, "clearTextPassword": 0}}}
```

Sonlar oraliqlari: `minimumPasswordLength` 0–128, `maximumPasswordAge` −1–999 (−1 muddatsiz), `minimumPasswordAge` 0–999, `passwordHistorySize` 0–24, `lockoutBadCount` 0–999; `passwordComplexity` va `clearTextPassword` mantiqiy qiymat yoki `0`/`1`. Oraliqdan tashqari yoki turi noto‘g‘ri qiymat saqlanmaydi (u «noma’lum» bo‘ladi). Natija `WIN-13`, `observed`; `windowsPolicy` parol maydonlari berilgan bo‘lsa `assessment` baholanadi: mezonga mos kelmasa `finding`, qiymat yetishmasa `not_checked`, hammasi mos bo‘lsa `pass`. Bu operator taqdim etgan fayl dalili; u jonli audit natijasi bilan aralashmaydi va qurilmaning haqiqiy holatini isbotlamaydi.

## Windows xavfsizlik sozlamalari nazoratlari (WIN-18…WIN-33)

Birinchi ikki o‘tishdan keyin kollektor ikkita doimiy, faqat o‘qiydigan PowerShell skriptini yana ketma-ket bajaradi (`windows_hardening_read`; har biri alohida jarayon va alohida xato chegarasi, birinchi ikki o‘tish natijasi har qanday xatoda saqlanadi). **Sozlamalar skripti** `StdRegProv` getterlari (`GetDWORDValue`, `GetStringValue`, `GetExpandedStringValue`, `EnumKey`, `EnumValues`) bilan qat’iy jadvaldagi `HKLM` kalitlarini (USBSTOR, RemovableStorageDevices, Policies\System, SecureBoot\State, LAPS, W32Time, LLMNR, WPAD, SMB1, LmCompatibilityLevel, SCHANNEL), to‘rt Run kalitini va yuklangan foydalanuvchi to‘plamlaridagi ekran saqlagich kalitlarini (`HKU`, faqat qurilmaning o‘zi ro‘yxatlagan lokal SID va ikki qat’iy ichki kalit), shuningdek `Win32_StartupCommand`, `Win32_NTEventlogFile` (Security jurnali hajmi va almashtirish qoidasi; hodisalar o‘qilmaydi), `Win32_NetworkAdapterConfiguration` va `Win32_ShadowCopy` (faqat mavjudligi va vaqti) ni o‘qiydi. **Sinflar skripti** `MSFT_ScheduledTask`, `Win32_EncryptableVolume`, `Win32_Tpm`, `Win32_DeviceGuard`, `RSOP_GPO`, `Win32_UTCTime` va `Win32_OperatingSystem` (tizim diski) ni o‘qiydi; faqat holatni qaytaruvchi uchta getter metodiga ruxsat bor: `GetEncryptionMethod`, `IsEnabled`, `IsActivated`. Kalit himoyachilari, tiklash paroli, TPM egalik siri, LAPS paroli, parol xeshlari, vazifa argumentlari va buyruq qatori argumentlari o‘qilmaydi yoki saqlanmaydi (faqat dastur yo‘li va argument bor-yo‘qligi). Skriptlar `WIN-HARDENING-SETTINGS` va `WIN-HARDENING-CLASSES` xato tekshiruvlarini beradi; ular bajarilmasa, tegishli nazorat shu o‘tishning o‘z natijasi (`error`, `permission_denied` yoki `not_checked`) va sababi bilan qoladi, `pass` bo‘lmaydi, avtorizatsiyalangan modul holati esa `limited` bo‘ladi.

Har bir nazorat saqlangan xom dalildan hosila natija beradi (`evidence.method = windows_control_analysis`, `details.sources` SHA-256 bilan). Manba yo‘q, takrorlangan, kesilgan, yaroqsiz, o‘qilmagan yoki ruxsat rad etilgan bo‘lsa natija `pass` bo‘lmaydi; reyestrda «o‘rnatilmagan» qiymat xavfsiz ham, xavfli ham deb hisoblanmaydi (nazoratda aksi yozilmagan bo‘lsa).

| Nazorat | Manba | Natija |
|---|---|---|
| `WIN-18` | `Win32_EncryptableVolume` (`ProtectionStatus`, `ConversionStatus`), `GetEncryptionMethod`, tizim diski | Tizim diski himoyalanmagan bo‘lsa `finding`; himoyalangan, to‘liq shifrlangan va usul kuchli o‘qilgan bo‘lsa `pass`; usul o‘qilmasa, apparat/eski usulda, oraliq holatda yoki ro‘yxat to‘liq bo‘lmasa `observed`. Ma’lumot disklari alohida ko‘rsatiladi. Kalitlar o‘qilmaydi |
| `WIN-19` | `USBSTOR\Start`, `RemovableStorageDevices` va `StorageDevicePolicies` qiymatlari | `observed` (bloklangan, faqat o‘qish, cheklanmagan, noma’lum); `usbStoragePolicy` bilan baholanadi |
| `WIN-20` | `RSOP_GPO` yoki oflayn `gpresult /x` | Qo‘llangan va rad etilgan GPO nomlari `observed`; `requiredGpos` bilan baholanadi |
| `WIN-21` | `Win32_NTEventlogFile` Security (`MaxFileSize`, `OverWritePolicy`), oflayn `auditpol /backup` | `observed`; `securityLogMinMB` va `requiredAuditSettings` bilan baholanadi |
| `WIN-22` | `EnableLUA`, `ConsentPromptBehaviorAdmin` | UAC o‘chiq yoki so‘rovsiz ko‘tarilish `finding`; yoqilgan va so‘rov bilan (1–4) `pass`; standart (5) yoki o‘qilmagan `observed`/`not_checked` |
| `WIN-23` | `Win32_Service`, imzolangan `windows-service` yozuvi | Yoqilgan xizmat ro‘yxat darajasi bilan `finding`; hech biri yoqilmagan va ro‘yxat to‘liq bo‘lsa `pass`; bo‘sh xizmatlar ro‘yxati o‘qilmagan hisoblanadi (`not_checked`) va hech qachon `pass` bermaydi; imzolangan ro‘yxat yo‘q bo‘lsa `observed`; `forbiddenServices` va `allowedServices` bilan to‘ldiriladi |
| `WIN-24` | Run/RunOnce kalitlari, `Win32_StartupCommand` | Kompyuter bo‘yicha Run yozuvi foydalanuvchi yoza oladigan yo‘ldan bo‘lsa `suspected` topilma; aks holda `observed`; `allowedAutoruns` bilan baholanadi (bo‘sh ro‘yxat `observed` qoladi, `pass` bermaydi) |
| `WIN-25` | `MSFT_ScheduledTask` (faqat dastur yo‘li) | SYSTEM vazifasi foydalanuvchi yoza oladigan yo‘ldan `suspected` topilma (`Yuqori`); aks holda `observed`; `allowedScheduledTasks` bilan baholanadi (bo‘sh ro‘yxat `observed` qoladi, `pass` bermaydi) |
| `WIN-26` | `UEFISecureBootEnabled` | 1 `pass`, 0 `finding`; yo‘q yoki o‘qilmagan `not_checked`, rad etilgan `permission_denied` |
| `WIN-27` | `Win32_Tpm` (`IsEnabled`, `IsActivated`, `SpecVersion`) | Mavjud, lekin yoqilmagan/faol emas `finding`; yoqilgan, faol va 2.0 `pass`; TPM yo‘q `observed` (`tpmRequired` bilan baholanadi) |
| `WIN-28` | `Win32_DeviceGuard` `SecurityServicesRunning` va `SecurityServicesConfigured` | Credential Guard ishlayotgan `pass`; sozlangan, lekin ishlamayotgan `finding`; ikkalasi yo‘q `observed` (`credentialGuardRequired` bilan baholanadi) |
| `WIN-29` | LAPS siyosati kalitlari mavjudligi; oflayn `msLAPS-PasswordExpirationTime` atributi | Jonli reyestr hech qachon `pass` bermaydi: o‘chirilgan siyosat yoki domen kompyuterida siyosat yo‘qligi `finding`, sozlangan siyosat `observed`. Atribut importi: atribut bor va `expiresUtc` `collectedAtUtc` dan keyin bo‘lsa `pass`; atribut bor, lekin ikkala vaqtdan biri berilmagan bo‘lsa `observed`; atribut yo‘q yoki muddati o‘tgan bo‘lsa `finding`; yaroqsiz vaqt maydoni butun bo‘limni `not_checked` qiladi. Parol hech qachon o‘qilmaydi |
| `WIN-30` | `Win32_ShadowCopy` (soni, sanasi); oflayn zaxira dalili | Soya nusxa zaxira emas, `observed`; faqat operator dalili `backupMaxAgeDays` bilan baholanadi; dalil bo‘lmasa noma’lum |
| `WIN-31` | `W32Time` xizmati, `Type`/`NtpServer` (guruh siyosati mahalliydan ustun), bitta soat o‘lchovi | `NoSync`, o‘chirilgan yoki avtomatik bo‘lib to‘xtagan xizmat `finding`; ishlayotgan xizmat va aniq tur `pass`; qolgani `observed`. Soat farqi axborot uchun |
| `WIN-32` | `InactivityTimeoutSecs` va yuklangan foydalanuvchi to‘plamlarida `ScreenSaveTimeOut`, `ScreenSaverIsSecure` | `observed`; `screenLockMaxSeconds` bilan baholanadi |
| `WIN-33` | SMBv1 (server, mijoz), LLMNR, NetBIOS, WPAD, SSL 2.0/3.0, TLS 1.0/1.1, NTLMv1 | Aniq yoqilgan komponent `finding`; hammasi aniq o‘chirilgan bo‘lsa `pass`; OS standarti yoki o‘qilmagan holat `observed` |

Antivirus va EDR (`WIN-06`, `WIN-09`): har bir aniqlangan mahsulot `evidence.details.detected[*]` ichida to‘rtta alohida holat bilan keladi: `installed` (mahsulot belgisi topildi), `active` (xizmat yoki Security Center holati: `true`, `false` yoki `null`), `updated` (mahsulotning o‘z imzo holati e’loni, Security Center; boshqa dalil bo‘lmasa `null`) va `inScope` (mahsulotning o‘z real-time himoyasi yoqilgani, hozir faqat Defender yozuvidan; aks holda `null`). Dalil bo‘lmagan yoki manbalar zid bo‘lgan holat `null` bo‘ladi, hech qachon `true` emas. Bu holatlar WIN-06 va WIN-09 hukmini o‘zgartirmaydi. Natija matnida ham shu holatlar oddiy so‘zlar bilan beriladi (faol, imzolar yangi, real-time himoya; dalil bo‘lmasa «noma’lum»). `inScope` bu yerda mahsulotning real-time himoyasi yoqilganini bildiradi, qurilma vakolat doirasida ekanini emas. Mahsulotlar ro‘yxati imzolangan `security-product` paketidan keladi (OFFLINE_TRUST.md).

### Windows xavfsizlik sozlamalari mezonlari

Mezonlar yuqoridagi `windowsPolicy` obyektiga qo‘shiladi: administrator **Sozlamalar → Siyosat va mezonlar → Audit siyosati → Windows xavfsizlik sozlamalari siyosati · ixtiyoriy** bo‘limida yoki `PUT /api/policy` orqali beradi. Xizmat saqlashdan oldin tekshiradi (noma’lum maydon, oraliqdan tashqari son, yaroqsiz qiymat yoki takroriy yozuv `400`). Mezon bo‘lmasa nazorat `observed` bo‘lib qoladi va hech qachon `pass` bo‘lmaydi; dalil to‘liq bo‘lmasa (kesilgan ro‘yxat, o‘qilmagan qiymat) mezon bo‘lsa ham hukm chiqarilmaydi. Natijada siyosat versiyasi yoziladi, saqlangan dalil o‘zgarmaydi.

| Maydon | Nazorat | Qabul qilinadigan qiymat |
|---|---|---|
| `usbStoragePolicy` | WIN-19 | `block` (USB saqlash bloklangan bo‘lishi shart) yoki `readOnly` (bloklangan yoki faqat o‘qish yetarli) |
| `requiredGpos` | WIN-20 | 200 tagacha GPO nomi |
| `securityLogMinMB` | WIN-21: jurnal chegarasi shundan kichik yoki to‘lganda hodisalarni almashtirmasa `finding`, aks holda `pass` | 1–4096 MB |
| `requiredAuditSettings` | WIN-21 (oflayn `auditpol`) | 100 tagacha `Kichik toifa=Success`, `=Failure` yoki `=Success and Failure` |
| `forbiddenServices` | WIN-23: yoqilgan xizmat `finding` | 200 tagacha xizmat nomi |
| `allowedServices` | WIN-23: imzolangan ro‘yxatdagi xizmatga istisno | 200 tagacha xizmat nomi |
| `allowedAutoruns` | WIN-24: hammasi ro‘yxatda bo‘lsa `pass`, ro‘yxatdan tashqari yozuv `Past` topilma | 500 tagacha dastur yo‘li yoki nomi (oxiridagi `*` prefiks), har biri 260 belgigacha |
| `allowedScheduledTasks` | WIN-25: hammasi ro‘yxatda bo‘lsa `pass`, ro‘yxatdan tashqari vazifa `Past` topilma (`\Microsoft\` ostidagi vazifalar solishtirilmaydi) | 500 tagacha vazifa yo‘li, har biri 260 belgigacha |
| `tpmRequired` | WIN-27: TPM yo‘q bo‘lsa `finding` | `true` yoki `false` |
| `credentialGuardRequired` | WIN-28: ishlamayotgan bo‘lsa `finding` | `true` yoki `false` |
| `backupMaxAgeDays` | WIN-30 (oflayn zaxira dalili) | 1–365 kun |
| `screenLockMaxSeconds` | WIN-32: kompyuter darajasidagi `InactivityTimeoutSecs` chegaradan oshmasa `pass`; undan uzoq yoki yuklangan foydalanuvchida bloklash yo‘q/uzoq bo‘lsa `finding`; faqat foydalanuvchi sozlamasi mos bo‘lsa `observed` (boshqa foydalanuvchilar noma’lum) | 30–86400 soniya |

Policy natijalari `WIN-POLICY-USB`, `WIN-POLICY-GPO`, `WIN-POLICY-SECURITY-LOG`, `WIN-POLICY-SERVICES`, `WIN-POLICY-AUTORUNS`, `WIN-POLICY-TASKS`, `WIN-POLICY-TPM`, `WIN-POLICY-CREDENTIAL-GUARD` va `WIN-POLICY-SCREEN-LOCK` kodlari bilan topilma yaratadi. Audit sozlamani o‘zgartirmaydi, xizmatni to‘xtatmaydi, dasturni o‘chirmaydi.

### Windows xavfsizlik sozlamalari dalilini import qilish (WIN-20, 21, 29, 30)

Administrator mashinada Windows vositalari bilan faylni o‘zi tayyorlaydi; ARKON hech qachon vositani ishga tushirmaydi va mashinaga ulanmaydi. Bo‘limlar `arkon-platform-evidence-v1` faylining `windows` obyektiga yoziladi (import tartibi «Platforma konfiguratsiyasi dalilini import qilish» bo‘limida). Quyidagi qiymatlar format namunasi.

```json
{"ip": "192.0.2.10", "windows": {
  "gpresultXml": "<?xml version=\"1.0\" encoding=\"utf-8\"?><Rsop>…</Rsop>",
  "auditPolicyCsv": "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\n…",
  "laps": {"passwordExpirationTimePresent": true, "expiresUtc": "2026-12-20T08:00:00Z", "collectedAtUtc": "2026-12-09T08:00:00Z"},
  "backup": {"tool": "Windows Server Backup", "lastSuccessfulBackupUtc": "2026-12-08T22:00:00Z", "collectedAtUtc": "2026-12-09T08:00:00Z"}}}
```

| Bo‘lim | Qabul qilinadigan dalil | Natija |
|---|---|---|
| `gpresultXml` | `gpresult /x` matni (2 000 000 belgigacha, 500 tagacha GPO). Faqat GPO nomi, identifikatori va qo‘llangan/rad etilgan belgisi saqlanadi; `DOCTYPE`, `ENTITY` va stil ko‘rsatmasi bor hujjat tahlilsiz rad etiladi | `WIN-20` `observed`, `origin: gpresult`; `requiredGpos` bilan baholanadi |
| `auditPolicyCsv` | `auditpol /backup` CSV matni (262 144 belgigacha, 300 tagacha qator). Faqat kichik toifa nomi, GUID va qiymat (0–3) saqlanadi | `WIN-21` `observed`; `requiredAuditSettings` bilan baholanadi |
| `laps` | `passwordExpirationTimePresent` (mantiqiy), `expiresUtc` va `collectedAtUtc` (Z yoki siljish bilan ISO 8601; `pass` uchun ikkalasi kerak). Bo‘limning yuqori darajasida nomida «password» bo‘lgan boshqa kalit bo‘lsa fayl butunlay rad etiladi va undan hech narsa saqlanmaydi (ichki obyektlardagi qiymatlar baribir saqlanmaydi) | `WIN-29`: atribut bor va muddat dalil olingan paytdan keyin tugasa `pass`; atribut bor, lekin `expiresUtc` yoki `collectedAtUtc` berilmagan bo‘lsa `observed` (muddat o‘tmaganligi tasdiqlanmadi); atribut yo‘q yoki muddati o‘tgan bo‘lsa `finding`; berilgan vaqt maydoni yaroqsiz bo‘lsa `not_checked` |
| `backup` | `tool` (64 belgigacha), `lastSuccessfulBackupUtc`, `collectedAtUtc` (oxirgi zaxira dalil olinishidan keyin bo‘lmasligi kerak) | `WIN-30` `observed` (yosh kunlarda); `backupMaxAgeDays` bilan baholanadi; tiklash sinovi tekshirilmaydi |

Yaroqsiz, kesilgan yoki takroriy bo‘lim (LAPS uchun yaroqsiz vaqt maydoni ham) `not_checked` bo‘ladi va undan hech narsa saqlanmaydi. Mezonlar bo‘yicha baho (`requiredGpos`, `requiredAuditSettings`, `backupMaxAgeDays`) import yozuvining `assessment` maydonida va siyosat versiyasi bilan saqlanadi; import yangi topilma yaratmaydi. Bu operator taqdim etgan fayl dalili: u jonli audit bilan aralashmaydi va qurilmaning haqiqiy holatini isbotlamaydi. Fayl yoshi tekshirilmaydi: eski fayl yangisi bilan bir xil baholanadi, shu sababli faylni yangi tayyorlang (`collectedAtUtc` dalil olingan vaqtni ko‘rsatadi). Mezonlar import vaqtida (jonli auditda checkpoint saqlanayotganda) qo‘llanadi va siyosat versiyasi yozuvda saqlanadi; siyosat keyin o‘zgarsa, allaqachon saqlangan yoki import qilingan audit qayta baholanmaydi: yangi audit o‘tkazing yoki faylni qayta import qiling.

## Linux nazoratlari (LNX-01…LNX-20)

Linux serveri SSH orqali (tekshirilgan host kaliti, faqat o‘qish) o‘qilganda kollektor eski sakkizta tekshiruvdan keyin `linux_commands.py` dagi doimiy buyruq jadvalini bajaradi. Buyruqlar kiritilgan qiymatdan tuzilmaydi, fayl yozmaydi, paket o‘rnatmaydi yoki paket bazasini yangilamaydi, `sudo` parol bilan ishlatilmaydi. Har bir buyruq alohida `LIN-*` tekshiruvi (`evidence.method = ssh_read_only`) sifatida saqlanadi; chiqish chegaralangan (paketlar 512 KB va 50 000 qatordan oshmaydi), kesilgan chiqish noma’lum hisoblanadi. Barcha o‘qishlar kollektorning umumiy muddatiga (`collectorTimeoutMs`, odatda 15 soniya; har bir buyruq ko‘pi bilan 4 soniya) sig‘ishi kerak: sekin xostda keyingi o‘qishlar bajarilmaydi va ularning nazorati noma’lum (`not_checked`) bo‘lib qoladi, hech qachon `pass` emas; bunda muddatni oshiring. Docker buyruqlari faqat systemd `docker.service` ni faol desa ishlatiladi (to‘xtatilgan xizmatning `docker.socket` ga ulanish xizmatni ishga tushirib yuborishi va nishonni o‘zgartirishi mumkin), `firewall-cmd` faqat faol `firewalld` da chaqiriladi; xizmat to‘xtagan yoki holati noma’lum bo‘lsa Docker ga so‘rov yuborilmaydi. Root bilan ishlaganda `iptables` va `nft` yadro filtrini o‘qiydi: eski (legacy) iptables yadro modulini avtomatik yuklashi mumkin, qoida yozilmaydi. Chiqish kodi 64 bo‘lsa (buyruq yoki fayl yo‘q) `not_applicable`, 77 bo‘lsa (o‘qishga ruxsat yo‘q) `permission_denied`, boshqa xato `not_checked`. Sirlar nishon xostning o‘zida filtrlanadi, shuning uchun ular saqlangan dalilga, snapshotga va eksportga ham tushmaydi: `/etc/shadow` dan faqat parol belgisi (o‘rnatilgan, bloklangan yoki bo‘sh) va muddatlar olinadi; `/etc/passwd` va `/etc/group` da parol maydoni `x` bilan almashtiriladi (shadow fayli bo‘lmagan xostda u xesh bo‘lishi mumkin), `passwd` dagi izoh maydoni bo‘sh chiqariladi; cron fayllaridan muhit qiymatlari va dastur argumentlari olinmaydi; PAM sozlamasida nomi pass, pw, secret, token, key yoki cred bilan boshlanadigan argumentning qiymati `[redacted]` bo‘ladi; `daemon.json` bir qatorga keltiriladi, URL dagi foydalanuvchi va parol olib tashlanadi, nomida token, pass, secret, key, auth, cred, cert, bearer, license, private, pw, hec yoki login bo‘lgan kalitlarning qiymati (oddiy massiv ham) `[redacted]` bo‘ladi. Bu nom bo‘yicha filtr: boshqa nom bilan yozilgan yoki ichma-ich massivdagi sir uni ushlamasligi mumkin, shuning uchun `daemon.json` dan faqat sozlama kalitlari kerak bo‘ladi, muhit o‘zgaruvchilari va konteyner ichi o‘qilmaydi.

Har bir `LNX-*` nazorat saqlangan xom dalildan hosila natija beradi (`evidence.method = linux_control_analysis`); `evidence.details.sources` manba tekshiruvlarini SHA-256 bilan ko‘rsatadi. Aniq bitta kuzatilgan `LIN-CONNECT` bo‘lmasa nazorat berilmaydi. Manba yo‘q, muvaffaqiyatsiz, kesilgan, yaroqsiz yoki takrorlangan bo‘lsa natija `not_checked`, `permission_denied` yoki `error`; hech qachon `pass` emas. Standart qiymatlar taxmin qilinmaydi: sshd yoki `login.defs` da yozilmagan qiymat noma’lum.

| Nazorat | Manba | Natija |
|---|---|---|
| `LNX-01` | `/etc/os-release` | Distributiv, versiya va oila `observed`; takroriy yoki yaroqsiz yozuv `not_checked`. Qo‘llab-quvvatlash muddati baholanmaydi (imzolangan hayotiy sikl yozuvi turi yo‘q) |
| `LNX-02` | `uname` | Kernel versiyasi va arxitektura `observed` |
| `LNX-03` | `LIN-PACKAGES`, `LIN-OS`, imzolangan distributiv tuzatma yozuvlari | Tuzatma versiyasidan past o‘rnatilgan paket `tentative`; teng yoki yuqori `observed`; mos yozuv yoki imzolangan to‘plam bo‘lmasa `not_checked`. Hech qachon `pass`; backport hisobga olinadi |
| `LNX-04` | dpkg yoki rpm ro‘yxati | Paketlar soni `observed`; kesilgan, yaroqsiz yoki ikki menejerdan kelgan ro‘yxat `not_checked` |
| `LNX-05` | Paketlar va imzolangan oflayn baza | CVE nomzodlari `tentative` (qo‘lda tasdiqlanadi); tuzatma o‘rnatilgan yoki nomzod yo‘q `observed`, zaiflik yo‘qligi isboti emas |
| `LNX-06` | `passwd`, `group`, `shadow` holati | Qo‘shimcha UID 0, parolsiz hisob, takroriy UID/nom (`passwd`, `group`, `shadow`) `finding`; `shadow` o‘qilmasa `pass` emas, `observed`; bo‘sh `passwd` yoki `group` yaroqsiz dalil: `not_checked` |
| `LNX-07` | `sudoers` va `sudoers.d` (include bilan), `passwd`, `group` | Hamma uchun to‘liq yoki parolsiz sudo `finding`; qolgan hisoblar `linuxPolicy.allowedSudoUsers` bilan; fayl o‘qilmasa `permission_denied`. Faqat `ALL` buyrug‘i to‘liq huquq hisoblanadi; `ALL` bo‘lmagan, lekin qobiq, `su`, muharrir yoki shunga o‘xshash dastur ishga tushiradigan qoida `shellRulePrincipals` ga yoziladi va siyosatdagi ro‘yxatda yo‘q hisob uchun `pass` bermaydi. `Defaults !authenticate` umumiy bo‘lsa `LNX-07-ALL`, ma’lum doira bilan cheklangan (`Defaults:user`) bo‘lsa doirasi ko‘rsatilgan `LNX-07-NOAUTH`. `#uid` qoidasi passwd bo‘yicha nomga aylanadi. Mahalliy hisob yoki guruhga aylanmagan nom (domen guruhi, `%:`, netgroup, passwdda yo‘q raqam, aniqlanmagan alias), tushunarsiz qator yoki 300 dan ko‘p hisob ro‘yxatni to‘liq emas qiladi: siyosat bilan ham `pass` berilmaydi |
| `LNX-08` | `sshd_config`, include fayllari, `sshd -T` | `PermitRootLogin yes` yoki `PermitEmptyPasswords yes` (umumiy yoki Match blokida) `finding`; ikkalasi `no` va Match bloklari to‘liq o‘qilgan bo‘lsa `pass`; boshqa kalit so‘zlar ko‘rsatiladi, baholanmaydi |
| `LNX-09` | `firewalld`, `ufw`, root bo‘lsa `nft` va `iptables` | Faol firewall va yopiq kiruvchi siyosat `pass`; ochiq siyosat yoki qoida yo‘qligi `finding`; standart siyosat (zona yoki `DEFAULT_INPUT_POLICY`) o‘qilmasa `observed`; yadro filtri o‘qilmasa `permission_denied` |
| `LNX-10` | `systemctl` ishlayotgan xizmatlar | Telnet, rsh, tftp va shu kabi eskirgan xizmat `finding`; qolganlari `linuxPolicy.forbiddenServices`, `allowedServices` bilan. Faqat `.service` birliklari o‘qiladi: socket orqali ishga tushadigan xizmat (`.socket`) ko‘rilmaydi va matnda shunday deyiladi |
| `LNX-11` | `systemctl` avtomatik yoqiladigan unit-fayllar | `LNX-10` kabi |
| `LNX-12` | Muhim fayllarning `stat` ruxsatlari | Ruxsati keng yoki egasi noto‘g‘ri fayl `finding`; majburiy fayl ro‘yxatda bo‘lmasa `pass` emas. RHEL, Rocky va AlmaLinux dagi shadow va gshadow (rejim 000) `stat` da `0` bo‘lib chiqadi va o‘qiladi |
| `LNX-13` | `login.defs`, pwquality, PAM, `shadow` muddatlari | `observed`; `linuxPolicy` parol mezonlari bilan baholanadi: ijobiy kredit qoidalari (`dcredit=1` ...) haqiqiy eng kam uzunlikni kamaytirishi mumkin, shuning uchun uzunlik talabi ular bilan `pass` bermaydi. Qiymat topilmasa `not_checked` |
| `LNX-14` | journald, rsyslog, syslog-ng, auditd holati | Jurnal xizmati yo‘q yoki jurnal doimiy emas `finding`; faol va saqlansa `pass`; auditd va uzoq serverga yuborish `linuxPolicy` bilan (auditd holati aniqlanmasa topilma emas, `observed`; faqat aniq `inactive` yoki `failed` topilma) |
| `LNX-15` | `LIN-SELINUX`, AppArmor | SELinux Enforcing yoki AppArmor majburlangan profillar bilan `pass`; Permissive yoki majburlangan profil yo‘q `finding`; profil soni o‘qilmasa `observed` |
| `LNX-16` | `lsblk` (swap `[SWAP]` ulanish nuqtasi bo‘yicha) | Hamma ulangan hajm shifrlangan (dm-crypt/LUKS) bo‘lsa `pass`; shifrlanmagan hajm yoki shifrlanmagan swap `observed`, `linuxPolicy.diskEncryptionRequired` bilan `finding` |
| `LNX-17` | cron, davriy cron va systemd timer | Hamma yoza oladigan joydagi dastur `finding`; aks holda `observed` (tasdiqlangan ro‘yxat yo‘q, `pass` emas) |
| `LNX-18` | Paketlar ro‘yxati; oflayn `linux.backup` | Jonli: zaxira vositasi paketi `observed`, topilmasa `not_checked`, hech qachon `pass`. Import: zaxira yoshi `observed`, `linuxPolicy.backupMaxAgeDays` bilan `pass` yoki `finding` |
| `LNX-19` | `timedatectl`, `chrony`, `timesyncd`, `ntp` fayllari | Hozir sinxronlangan `pass`, sinxronlanmagan `finding`; sozlangan serverlar `linuxPolicy.allowedTimeServers` bilan |
| `LNX-20` | Docker soketi, API porti, `daemon.json`, ishlayotgan konteynerlar | Shifrlanmagan ochiq API porti yoki hamma uchun yoziladigan soket `finding`; imtiyozli yoki host rejimli konteyner `observed` (`linuxPolicy.allowedPrivilegedContainers` bilan `finding`); Docker faqat systemd `docker.service` ni faol desa so‘raladi (`docker.api=notrunning` yoki `unknown`: so‘rov yuborilmaydi, `observed`); `pass` uchun hammasi aniq bo‘lishi kerak: API o‘qilgan, konteynerlar ro‘yxati to‘liq, `daemon.json` yo‘q (buyruq shuni aytadi) yoki o‘qilgan va yaroqli, 2375/2376 portlar `ss` bilan o‘lchangan, soket ruxsati ma’lum; aks holda `observed` va nima aniqlanmagani matnda. Docker yo‘q bo‘lsa `not_applicable` |

`LNX-03` va `LNX-05` imzolangan bilim paketidagi distributiv yozuvlari va qurilma `advisories` ro‘yxatidan (`evidenceKind: linux-package`) hosil bo‘ladi; yozuv bo‘lmasa holat noma’lum, sana yoki paket uydirilmaydi. Natijalar **Auditlar → Qurilma tafsilotlari**, **Muvofiqlik**, **Topilmalar** va hisobotlarda mavjud umumiy yo‘llar orqali ko‘rinadi.

### Linux tashkilot siyosati

Administrator **Sozlamalar → Siyosat va mezonlar → Audit siyosati → Linux siyosati · ixtiyoriy** bo‘limida yoki `PUT /api/policy` orqali ixtiyoriy `linuxPolicy` obyektini beradi. Xizmat uni saqlashdan oldin tekshiradi (noma’lum maydon, takroriy yoki yaroqsiz yozuv, oraliqdan tashqari son `400` beradi). Siyosat audit natijasi har safar saqlanayotganda (har bir nuqtada) va import paytida nusxaga tatbiq etiladi; saqlangan dalil o‘zgarmaydi, natijada siyosat versiyasi (`policyCriterion`) yoziladi va siyosat keyin o‘zgarsa saqlangan audit qayta baholanmaydi. Siyosat bo‘lmasa yoki maydon bo‘sh bo‘lsa, nazorat `observed` bo‘lib qoladi va `pass` bo‘lmaydi. Dalil xeshi mos kelmasa siyosat qo‘llanmaydi; o‘qib bo‘lmagan qiymat qoidani qanoatlantirmaydi.

| Maydon | Nazorat | Qabul qilinadigan qiymat |
|---|---|---|
| `allowedSudoUsers` | LNX-07: ro‘yxatda yo‘q to‘liq sudo hisobi `Yuqori` topilma (`LNX-07-POLICY`); ro‘yxatda yo‘q hisobning qobiq yoki muharrir orqali root ga olib boradigan qoidasi `pass` ni to‘xtatadi (`observed`); `root` doim ruxsat etilgan | 200 tagacha hisob nomi |
| `forbiddenServices` | LNX-10, LNX-11: taqiqlangan xizmat ishlasa yoki yoqilgan bo‘lsa `Yuqori` topilma (`LNX-10-POLICY`, `LNX-11-POLICY`) | 200 tagacha xizmat nomi (`telnet` yoki `telnet.service`; oxiridagi `*` prefiks). `.socket`, `.timer` kabi boshqa birlik turlari rad etiladi, chunki ular o‘qilmaydi |
| `allowedServices` | LNX-10, LNX-11: ro‘yxat berilsa, unda yo‘q xizmat `Past` topilma (`-UNLISTED`) | 500 tagacha, xuddi shu shaklda |
| `passwordMinLength` | LNX-13: eng qisqa parol uzunligi | 1–128 |
| `passwordMaxAgeDays` | LNX-13: parol eng ko‘p amal qilish muddati | 1–999 kun |
| `passwordHistoryMin` | LNX-13: parol tarixi | 0–24 |
| `lockoutThresholdMax` | LNX-13: bloklash chegarasi | 1–999 urinish |
| `diskEncryptionRequired` | LNX-16: shifrlanmagan hajm `O‘rta` topilma | `true` yoki `false` |
| `auditdRequired` | LNX-14: auditd aniq `inactive` yoki `failed` bo‘lsa `O‘rta` topilma; holati aniqlanmasa topilma emas, `observed` | `true` yoki `false` |
| `remoteLoggingRequired` | LNX-14: rsyslog yuborish qoidasi topilmasa nomzod (`tentative`): boshqa vositalar tekshirilmaydi | `true` yoki `false` |
| `allowedTimeServers` | LNX-19: sozlamadagi boshqa vaqt serveri `Past` topilma | 50 tagacha server nomi yoki IP |
| `allowedPrivilegedContainers` | LNX-20: ro‘yxatdan tashqari imtiyozli yoki host rejimli konteyner `Yuqori` topilma (`LNX-20-POLICY`) | 200 tagacha konteyner nomi |
| `backupMaxAgeDays` | LNX-18: faqat import qilingan `linux.backup` dalili uchun | 1–365 kun |

Ro‘yxat yozuvlari 128 belgigacha, `\` va `|` belgilarisiz, nomlar katta-kichik harfga e’tiborsiz solishtiriladi va takrorlanmaydi. Audit xizmatni to‘xtatmaydi, hisob, fayl yoki konteynerni o‘zgartirmaydi.

## Kamera va NVR nazoratlari

TZ 11-bo‘limdagi nazoratlar (CAM-01…23) audit hisobi `onvif` protokoli bo‘lgan host uchun bajariladi. Faqat o‘qish rejimidagi ONVIF operatsiyalari ruxsat etilgan ro‘yxatdan yuboriladi: `GetServices`, `GetUsers`, `GetDynamicDNS`, `GetVideoSources`, `GetProfiles`, `GetStreamUri`, `GetRecordingSummary`, `GetRecordings`, `GetRecordingJobs`, `GetRecordingJobState`, `GetReceivers`, `GetReceiverState` va avvalgi qurilma, vaqt, protokol, NTP va imkoniyat o‘qishlari. Sozlashni o‘zgartiradigan, qayta yuklaydigan, tizim jurnali yoki zaxira nusxasini oladigan va video yoki audio oqimini oladigan operatsiyalar mavjud emas. `GetStreamUri` faqat manzil matnini qaytaradi, oqimga ulanilmaydi.

Barcha so‘rovlar audit hostining tekshirilgan HTTPS ulanishida ketma-ket, 256 KiB javob va 80 so‘rov chegarasi bilan yuboriladi; qo‘shimcha bosqich uchun alohida muddat (`min(60, timeout × 3)` soniya) bor. Ketma-ket ikki transport xatosi, HTTP darajasidagi rad etish (401/403; bitta amal haqidagi SOAP `NotAuthorized` xatosi emas), sertifikat tekshiruvining muvaffaqiyatsizligi yoki so‘rov byudjetining tugashi bosqichni to‘xtatadi, qolgan o‘qishlar `not_checked` bo‘ladi. Qurilma e’lon qilgan xizmat manzili faqat `/onvif/…` yo‘li sifatida va faqat uning hosti audit qilinayotgan IP yoki kutilgan host nomiga teng bo‘lganda, allaqachon ruxsat etilgan endpointda ishlatiladi. Boshqa host, so‘rov qatori, userinfo yoki yaroqsiz yo‘l ko‘rsatilsa manzil kuzatilmaydi va `ONVIF-ENDPOINTS` da `other_host` / `invalid_path` deb yoziladi. Yo‘naltirish (redirect) hech qachon kuzatilmaydi.

Qurilma turi (kamera yoki NVR/DVR) faqat qurilmaning o‘zi e’lon qilgan xizmatlar, video manbalar soni, qabul qilgichlar (receiver) yoki o‘z model nomi bo‘yicha aniqlanadi; port yoki banner bo‘yicha taxmin qilinmaydi. Noaniq qurilma `unclassified` bo‘lib qoladi va tur belgilanmaydi.

Har bir `CAM-*` tekshiruvi `camera_control_analysis` usuli bilan yoziladi va manba ONVIF tekshiruvlarini identifikator hamda SHA-256 orqali ko‘rsatadi. Manba faqat bitta bo‘lsa, `observed` bo‘lsa, usuli `onvif_https_read_only` bo‘lsa va TLS tekshirilgan bo‘lsa ishlatiladi. Takroriy, soxta yoki muvaffaqiyatsiz manba `not_checked` yoki manbaning o‘z natijasini (`permission_denied`, `unreachable`, `error`, `not_applicable`) beradi, hech qachon `pass` emas.

| Kod | Dalil | Baholash |
|---|---|---|
| CAM-01, CAM-02, CAM-03 | `GetDeviceInformation`, `GetServices`, `GetCapabilities`, `GetVideoSources`, `GetReceivers` | Kamera yoki NVR/DVR faqat qurilma o‘zi e’lon qilgan belgilar bo‘yicha `observed`; faqat model nomiga tayansa `tentative`; noaniq — `not_checked`. Ishlab chiqaruvchi va model «qurilmaning o‘z ma’lumoti» deb yoziladi |
| CAM-04, CAM-21 | ONVIF firmware va imzolangan 1.4 paketdagi `onvifManufacturer` + `onvifModel` yozuvi ([OFFLINE_TRUST.md](OFFLINE_TRUST.md#qurilma-modeli-hayotiy-sikli-net-02-net-14)) | Firmware `observed`; minimal versiyadan past — `finding`, past emas — `pass`; muddat tugagan — `finding`. Yozuv, paket yoki o‘qilgan firmware yo‘q bo‘lsa `not_checked`; ma’lumotnoma xatosi `error` |
| CAM-05 | Qurilma e’lon qilgan ishlab chiqaruvchi, model va firmware matni; `camera-firmware` turidagi imzolangan advisory | Faqat `candidate` (`tentative`, qo‘lda tasdiqlash kerak). Hech qachon `pass` yoki tasdiqlangan topilma emas |
| CAM-06 | `GetNetworkProtocols`, TCP ochiq/rad etilgan portlar (21, 23), `WEB-04` | ONVIF HTTP yoqilgan, 21/23 ochiq yoki veb-portda eskirgan TLS (`WEB-04` `finding`) — `finding`. `pass` faqat ro‘yxatda bitta HTTP qatori bo‘lib uning `Enabled` qiymati aniq `false`/`0` o‘qilganda, 21 va 23 rad etilganda va har bir `WEB-04` natijasi `pass` yoki `not_applicable` bo‘lganda. Bo‘sh yoki kesilgan ro‘yxat, HTTP qatori yo‘qligi yoki takrorlanishi, o‘qilmagan `Enabled`, baholanmagan `WEB-04` (`not_checked`, `error`, `unreachable`) va bir portga takroriy `WEB-04` — `not_checked`. Veb TLS bo‘yicha da’vo faqat baholangan veb-port bo‘lsa yoziladi |
| CAM-07 | `GetStreamUri`, `GetProfiles` | `rtsp://` yoki `http://` — shifrlanmagan (Past); manzilda foydalanuvchi ma’lumoti bo‘lsa — Yuqori (manzildagi foydalanuvchi nomi va parol hech qayerda saqlanmaydi); multicast avtomatik boshlanishi — `finding`. `pass` faqat barcha profillar uchun manzil va multicast holati to‘liq va xavfsiz o‘qilganda (profillar ro‘yxati o‘z sanog‘iga mos bo‘lishi shart). `pass` matni bu faqat qurilma taklif qilgan manzil ekanini, oddiy RTSP ham qabul qilinishi mumkinligini va oqim ochilmaganini yozadi |
| CAM-08, CAM-10 | `GetReceivers`, `GetReceiverState` va shu auditdagi boshqa qurilmalar | NVR manbalaridan faqat shu auditdagi qurilma manzillari bog‘lanadi; audit tashqarisidagi manzilga ulanilmaydi. Qabul qilgich `NotConnected` va kamera javobsiz — `finding` (O‘rta); `NotConnected`, kamera javob beradi — `finding` (Past, `tentative`); ulangan va javob beradi — `pass`; qolgan zid yoki noaniq holat `observed` / `not_checked` |
| CAM-09 | `GetReceivers`, `GetReceiverState` | Ulanishi kerak bo‘lgan barcha qabul qilgichlar `Connected` va ro‘yxat to‘liq — `pass`; `NotConnected` — `finding`. Rejimi `NeverConnect` bo‘lgan qabul qilgichning `NotConnected` holati kutilgan holat: topilma emas, `pass` hisobida ham yo‘q deb alohida yoziladi. Takrorlangan qabul qilgich belgisi, ro‘yxatda yo‘q belgi uchun holat qatori, kesilgan yoki o‘qilmagan holat — `observed`, hech qachon `pass`. Kamera uchun `not_applicable` |
| CAM-11 | `WEB-05`, `WEB-06`, `WEB-09`, `WEB-12` | Bitta CAM-11 topilmasi (biror port uchun `finding` bo‘lsa). `pass` faqat har bir kuzatilgan veb-port to‘liq baholanganda: `WEB-05`, `WEB-09`, `WEB-12` har biri bir martadan va `pass`/`not_applicable`; HTTP port uchun qo‘shimcha `WEB-06` `pass` (HTTPS portda `WEB-06` yo‘q va bo‘lmasligi kerak); port sxemasi dalilda yozilgan bo‘lishi shart. Bitta tekshiruv, yetishmaydigan, takrorlangan, noma’lum yoki o‘qilmagan natija — `observed`. `pass` matni faqat haqiqatda baholangan tekshiruvlarni sanaydi va baholanmaganini («Baholanmagan: WEB-06 …» — faqat HTTPS port bo‘lsa) alohida yozadi; faqat ildiz sahifaning HEAD javobi tahlil qilingani aytiladi |
| CAM-12 | `NET-09` | Kamera/NVR uchun `NET-09` natijasining aksi; yangi topilma yaratmaydi |
| CAM-13 | `GetUsers` | Zavod hisobini eslatuvchi nom — `tentative`, aks holda `observed`; ro‘yxat kesilgan va zavod nomi ko‘rinmagan bo‘lsa `not_checked` (faqat o‘qilgan nomlar sanaladi). Parol hech qachon sinalmaydi, `pass` yo‘q |
| CAM-14 | `ONVIF-TLS` va `WEB-03` | WEB-03 bilan bir xil sertifikat mezonlari (muddat, kalit, imzo, ishonch) |
| CAM-15 | `GetSystemDateAndTime`, `GetNTP` | 300 soniyadan ortiq farq yoki qo‘lda vaqt va NTP yo‘q — `finding`; NTP, server va farq ma’lum bo‘lsa `pass` (server bilan aloqa tekshirilmaydi); server DHCP orqali olinadigan bo‘lsa va nom ko‘rsatilmasa, matn buni «DHCP orqali» deb yozadi |
| CAM-16, CAM-18, CAM-23 | Standart ONVIF o‘qishida yo‘q (jurnal, disk, zaxira) | Jonli holatda `not_checked`; `GetSystemLog` va `GetSystemBackup` hech qachon chaqirilmaydi. Quyidagi `recorder` / `camera` oflayn dalili ishlatiladi |
| CAM-17 | `GetDynamicDNS` | `ClientUpdates` yoki `ServerUpdates` yoqilgan — `finding`, aks holda `observed` |
| CAM-19 | `GetRecordingJobs`, `GetRecordingJobState`, `GetRecordingSummary` | Xato holati yoki `Idle` (topshiriq rejimi yoki o‘z holati) — `finding`; faol topshiriq bilan 900 soniyadan eski ma’lumot — `finding` (`suspected`, harakat bo‘yicha yozuvda bu me’yor bo‘lishi mumkin). `pass` faqat har bir topshiriqning rejimi ham, o‘z holati ham `Active` deb aniq o‘qilganda (bo‘sh, yo‘q, noma’lum yoki boshqa holat tasdiqlanmagan hisoblanadi), topshiriq belgilari takrorlanmaganda, ro‘yxat to‘liq va oxirgi yozuv yangi bo‘lganda. Aks holda `observed` |
| CAM-20 | `GetRecordingSummary`, `GetRecordings` | Eng eski va eng yangi qayd oralig‘i `measurement` (soniya); `cameraRetentionMinDays` bo‘lsa shu bo‘yicha baholanadi. O‘lchov faqat yozuvlar soni 1 va undan ko‘p butun son bo‘lsa, ikkala vaqt yaroqli bo‘lsa, eng eskisi 2000-yil 1-yanvardan keyin, eng yangisi qurilma vaqtidan (o‘qilmasa audit kompyuteri vaqtidan) 300 soniyadan ortiq keyin bo‘lmasa va oraliq 3650 kundan oshmasa beriladi. Yozuvlar soni 0 — `observed` (o‘lchovsiz); soni o‘qilmagan yoki vaqtlar ishonchsiz — `not_checked`. Bunday holatda tashkilot mezoni hech qachon `pass`/`finding` bermaydi |
| CAM-22 | `GetUsers` | Administrator darajali hisoblar soni `measurement` (ta hisob); `cameraAdminAccountsMax` bo‘lsa shu bo‘yicha. O‘lchov faqat ro‘yxat bo‘sh emas, kesilmagan, har bir hisobning nomi bor va darajasi ONVIF darajalaridan biri (`Administrator`, `Operator`, `User`, `Anonymous`, `Extended`; harf kattaligi hisobga olinmaydi) bo‘lsa va nomlar takrorlanmasa beriladi. `Anonymous` darajasi — `finding`; ro‘yxat kesilgan, bo‘sh, o‘qilmagan/noma’lum daraja yoki takroriy nom bo‘lsa `not_checked` (o‘lchovsiz, mezon qo‘llanmaydi) |

Natijalar qurilma tafsilotida, muvofiqlik sahifasida (`checkIds` ga `CAM-07` kabi kod yoziladi) va hisobotlarda boshqa tekshiruvlar bilan bir xil yo‘l orqali ko‘rinadi. Saqlangan audit natijasi o‘zgarmaydi: tashkilot mezonlari va qurilmalararo bog‘lanishlar (CAM-08, CAM-10, CAM-12) natija o‘qilganda nusxaga qo‘llanadi.

### Kamera va NVR sozlamalari dalili

Quyidagi bo‘limlar `arkon-device-evidence-v1` import faylida (yuqoridagi «Qurilma konfiguratsiyasi dalilini import qilish» bo‘limiga qarang) qurilmaning o‘z sozlamalaridan olingan ma’lumotni beradi. Ro‘yxatda yo‘q maydon hech qachon nusxalanmaydi; mantiqiy qiymat o‘rniga matn yoki son, oraliqdan tashqari son, takroriy disk yoki o‘zaro zid qiymat `not_checked` beradi va tafsilotsiz qoladi. Natija operator taqdim etgan ma’lumotga tayanadi, audit uni jonli kuzatmagan.

| Bo‘lim | Maydonlar | Nazorat |
|---|---|---|
| `recorder` | `channelCount` (butun, 1–4096), `channelsConnected` va `channelsRecording` (butun, 0 dan `channelCount` gacha) | `NVR-CHANNELS` (CAM-09), `NVR-RECORDING` (CAM-19) |
| | `disks`: `[{"slot": "1", "state": "healthy"}]` (1–64 ta; `slot` takrorlanmaydi; `state`: `healthy`, `degraded`, `failed`, `missing`) | `NVR-DISKS` (CAM-18) |
| | `effectiveRetentionDays` (butun, 0–36500), ixtiyoriy `requiredRetentionDays` (1–3650) | `NVR-EFFECTIVE-RETENTION` (CAM-20) |
| | `adminAccountCount` (butun, 0–1000), ixtiyoriy `maxAdminAccounts` (1–1000) | `NVR-ADMIN-ACCOUNTS` (CAM-22) |
| | `securityLogEnabled`, `logForwardingConfigured` | `NVR-SECURITY-LOG` (CAM-16) |
| | `configurationBackupConfigured`, `lastBackupDate` | `NVR-CONFIG-BACKUP` (CAM-23) |
| | `ntpEnabled` | `NVR-NTP` (CAM-15) |
| `camera` | `telnetEnabled`, `ftpEnabled`, `httpEnabled` | `CAMERA-LEGACY-PROTOCOLS` (CAM-06) |
| | `streamEncryptionEnabled`, `multicastEnabled` | `CAMERA-STREAM-PROTECTION` (CAM-07) |
| | `managementHttpsOnly` | `CAMERA-MANAGEMENT-CHANNEL` (CAM-11) |
| | `factoryDefaultCredentialsInUse` | `CAMERA-DEFAULT-ACCOUNT` (CAM-13) |
| | `cloudServiceEnabled`, `p2pEnabled` | `CAMERA-CLOUD-P2P` (CAM-17) |
| | `adminAccountCount`, `securityLogEnabled`, `logForwardingConfigured`, `configurationBackupConfigured`, `ntpEnabled` | `CAMERA-ADMIN-ACCOUNTS`, `CAMERA-SECURITY-LOG`, `CAMERA-CONFIG-BACKUP`, `CAMERA-NTP` (CAM-22, 16, 23, 15) |

Mavjud `nvr` bo‘limi (`NVR-RETENTION-CONFIG`) o‘zgarmagan. Import natijasi doim `observed` yoki `not_checked`; fayldagi baho `assessment` maydonida saqlanadi.

## Printer va IT IoT nazoratlari

TZ 12.1-bo‘limdagi nazoratlar (PRN-01…13, IOT-01…10) faqat qurilmaning o‘zi printer yoki IT IoT deb e’lon qilgan holatda chiqariladi. Nazorat modullari hech qachon ulanish ochmaydi: ular auditda saqlangan TCP, HTTP, TLS va SNMP tekshiruvlarini o‘qiydi. Chop etish ishlari, hujjatlar, foydalanuvchi nomlari va displey matni o‘qilmaydi; IPP, LPD va JetDirect ma’lumoti yuborilmaydi, sinov varag‘i chop etilmaydi, hech narsa yozilmaydi (SET yo‘q).

### SNMP qurilma profili

**Sozlamalar → Hisoblar ombori → Hisob qo‘shish** oynasida SNMPv3 hisobi uchun «Printer va IT IoT qurilma ma’lumotini ham o‘qish · ixtiyoriy» belgisi (sukut bo‘yicha o‘chiq) qo‘yilsa, `POST /api/vault` so‘rovi `deviceProfile: "printer-iot"` maydonini yuboradi. Belgilanmagan hisob eski xulqda qoladi va qurilma MIBlarini o‘qimaydi. Profil faqat `authPriv` SNMPv3 hisobi va scope ichidagi manzil uchun ishlaydi. Faqat standart jadvallar `GET`/`GETNEXT` bilan o‘qiladi (jadval boshiga 16 qator, jami 3 × 17 + 3 so‘rovdan ko‘p emas): `HOST-RESOURCES-MIB` (qurilmalar, printer, saqlash), `Printer-MIB` (umumiy ma’lumot, sarf materiallari, ogohlantirishlar, kanallar), `ENTITY-MIB`, `UPS-MIB` (faqat identifikatsiya guruhi), `IF-MIB`/`IP-MIB` (MAC). Ishlab chiqaruvchi MIBlari, SNMPv1/v2c va community qiymatlari ishlatilmaydi. Natija `SNMP-HR-DEVICES`, `SNMP-HR-PRINTER`, `SNMP-PRT-GENERAL`, `SNMP-PRT-SUPPLIES`, `SNMP-PRT-ALERTS`, `SNMP-PRT-CHANNELS`, `SNMP-HR-STORAGE`, `SNMP-ENTITY`, `SNMP-UPS-IDENT`, `SNMP-IP-MAC` tekshiruvlari sifatida saqlanadi; zaxiradagi qurilma inventarida `category: "printer"`, `deviceType` (`Printer` yoki `IT IoT`) va `iotClass` (`ups`) yoziladi.

Rol faqat qurilmaning o‘z e’lonidan aniqlanadi: HOST-RESOURCES printer turi yoki Printer-MIB qatorlari — printer; UPS-MIB identifikatsiyasi — IT IoT (UPS). Ikkalasi bir vaqtda e’lon qilinsa yoki hech biri bo‘lmasa rol belgilanmaydi va nazoratlar chiqarilmaydi. Port, banner yoki sahifa sarlavhasi rolni belgilamaydi. UPS-dan boshqa IT IoT sinflari (sensor, shlyuz, kirish nazorati) uchun standart MIB yo‘q, ular faqat quyidagi oflayn dalil bilan baholanadi.

Rolning chegarasi: profil yoqilgan bo‘lsa, HOST-RESOURCES jadvalida printer qatori e’lon qilgan har qanday qurilma (masalan, mahalliy chop etish navbati bor fayl server) printer deb belgilanadi va SNMP inventaridan `category: "printer"` oladi; boshqa hisob bilan olingan server toifasini almashtirishi mumkin. Shu sababli profilni faqat printer yoki UPS bo‘lishi kutilgan qurilmalar doirasidagi hisobga yoqing. Profil yoqilmagan SNMP hisobi bilan o‘qilgan printer uchun PRN-09 va PRN-10 chiqmaydi: ular faqat rol e’lon qilingan qurilmaga qo‘llanadi.

Qiymatlar qat’iy turda qabul qilinadi (butun son, UTF-8 matn): boshqa turdagi qiymat (masalan, Latin-1 matn yoki Gauge32) jadvalni to‘liqsiz qiladi va PRN-13 uchun `pass` bermaydi. `hrPrinterDetectedErrorState` ning bo‘sh (nol uzunlikdagi) qiymati RFC 2790 bo‘yicha «xato belgisi yo‘q» deb o‘qiladi; `pass` uchun baribir `hrDeviceStatus` ishlayotgan va `hrPrinterStatus` aniq bo‘lishi shart. Profil bosqichi kutilmagan xato bilan to‘xtasa, avval o‘qilgan `SNMP-SYSTEM` va interfeys natijalari saqlanadi va `SNMP-DEVICE-PROFILE` tekshiruvi `not_checked` bo‘ladi.

Har bir `PRN-*` va `IOT-*` tekshiruvi `device_control_analysis` usuli bilan yoziladi va manba tekshiruvlarini identifikator hamda SHA-256 orqali ko‘rsatadi. Manba faqat bitta bo‘lsa va kutilgan usul bilan `observed` bo‘lsa ishlatiladi. Yo‘q, takroriy, yaroqsiz yoki muvaffaqiyatsiz manba `not_checked` yoki manbaning o‘z natijasini (`permission_denied`, `unreachable`, `error`) beradi, hech qachon `pass` bermaydi. Qurilmaning o‘zi e’lon qilgan qiymat (ishlab chiqaruvchi, model, firmware, holat) «qurilmaning o‘z ma’lumoti» deb yoziladi.

| Kod | Dalil | Baholash |
|---|---|---|
| PRN-01, IOT-01 | `SNMP-ENTITY`, `SNMP-HR-PRINTER`, `SNMP-PRT-GENERAL`; IT IoT uchun `SNMP-UPS-IDENT` | Ishlab chiqaruvchi va model qurilmaning o‘z e’loni bo‘yicha `observed`; biri e’lon qilinmasa `not_checked`. UPS uchun to‘liq UPS-MIB uchligi afzal, ENTITY-MIB bilan aralashtirilmaydi |
| PRN-02 | `SNMP-IP-MAC`, audit kompyuterining qo‘shnilar jadvali | Qurilma e’lon qilgan MAC va qo‘shnilar jadvali bir xil — `observed`; bir-biriga zid — `tentative`; nol yoki guruh MAC e’lon qilingan bo‘lsa rad etiladi. Hech qachon `pass` emas |
| PRN-03, IOT-02 | `SNMP-ENTITY` (firmware, dastur), IT IoT uchun `SNMP-UPS-IDENT` | Qurilmaning o‘z versiyasi `observed`. Tarmoq kartasi (agent) versiyasi qurilma firmware i sifatida ishlatilmaydi. Versiya e’lon qilinmasa `not_checked`; yangilanish o‘rnatilgani aniqlanmaydi |
| PRN-04, IOT-03 | Qurilma e’lon qilgan ishlab chiqaruvchi, model, firmware va imzolangan `printer-firmware` / `iot-firmware` advisory | Faqat `candidate` (`tentative`, qo‘lda tasdiqlash kerak). Hech qachon `pass` yoki tasdiqlangan topilma emas. Imzolangan NVD paketi yoki mos advisory bo‘lmasa nomzod yo‘q ([OFFLINE_TRUST.md](OFFLINE_TRUST.md)) |
| PRN-05, IOT-06 | `TCP-23`, `TCP-21`, printer uchun `TCP-515`, `TCP-9100`; `SNMP-PRT-CHANNELS`; veb-portlarda `WEB-04` | Port ochiq yoki Printer-MIB kanali ma’lumot qabul qilayotgan eski kanal (LPD, RAW, FTP, TFTP) — `finding` (Telnet — Yuqori, FTP — O‘rta, LPD/RAW — Past). `pass` faqat barcha portlar rad etilganda va printerning o‘zi e’lon qilgan kanallar jadvali (`SNMP-PRT-CHANNELS`) to‘liq o‘qilganda; javobsiz yoki tekshirilmagan port, shuningdek yo‘q, rad etilgan, kesilgan yoki takrorlangan kanallar jadvali — `not_checked` (nostandart portdagi eski kanal istisno qilinmaydi). Ochiq port esa jadval o‘qilmasa ham `finding`. UDP xizmatlari, SNMPv1/v2c va SMBv1 jonli tekshirilmaydi (matnda yoziladi). 515 va 9100 portlari tekshirilishi uchun operator audit portlariga 21, 23, 515 va 9100 ni kiritishi kerak |
| PRN-06 | `WEB-01`, `WEB-07`, `WEB-06` | Boshqaruv sahifasi shifrlanmagan HTTP orqali ochiq — `finding` (O‘rta); HTTP/HTTPS orqali ochiq, lekin shifrlanmagan emas — `observed` (boshqa tarmoqlardan ochiqligi baholanmaydi, muvofiqlik xulosasi yo‘q); HTTP javobi o‘qilmasa `not_checked` |
| IOT-05 | `WEB-05`, `WEB-06`, `WEB-09`, `WEB-12` | Veb-interfeys sarlavhalari, shifrlanmagan kanal, konfiguratsiya va cookie nazoratlaridan biri `finding` bo‘lsa — `finding`; `pass` faqat har bir kuzatilgan veb-port to‘liq baholanganda ([CAM-11](#kamera-va-nvr-nazoratlari) bilan bir xil mezon) |
| PRN-07 | `SNMP-SYSTEM` | SNMPv3 `authPriv` so‘roviga javob berdi va faqat o‘qish ruxsati berildi — `observed` (SHA-1 bo‘lsa eslatma bilan). SNMPv1/v2c va standart community tekshirilmaydi, yozish ruxsati sinalmaydi, shu sababli jonli `pass` yo‘q; `printer` oflayn dalili bu holatni baholaydi |
| PRN-08, IOT-07 | `WEB-01`, `WEB-06` | Shifrlanmagan HTTP portida Basic autentifikatsiya so‘ralsa — `finding` (Yuqori); aks holda faqat `observed` (ildiz sahifa HEAD javobi), hech qachon `pass` emas. Parol sinalmaydi, kirilmaydi va zavod hisobi tekshirilmaydi; zavod hisobi va boshqaruv autentifikatsiyasi `printer`/`iot` oflayn dalili bilan baholanadi |
| PRN-09, IOT-08 | `NET-09` | Tashkilot segmentatsiya siyosati natijasining aksi (`device_policy_link`); yangi topilma yaratmaydi |
| PRN-10 | `NET-07` | Tashkilot ruxsat etilgan xizmatlar ro‘yxati natijasining aksi; yangi topilma yaratmaydi |
| IOT-09 | `NET-01` | Qurilma tasdiqlangan inventarda bormi — `NET-01` natijasining aksi; yangi topilma yaratmaydi |
| PRN-11 | `WEB-03` | `WEB-03` bilan bir xil sertifikat mezonlari (muddat, kalit, imzo, ishonch). IPPS (631) va boshqa portlarda TLS tekshirilmaydi |
| PRN-12 | `SNMP-HR-STORAGE`, `printer` oflayn dalili | Qattiq disk e’lon qilingan — `observed` (ishlar diskda qolishi mumkin); disk ko‘rinmasa ham `observed`, ammo ishlar xotirada qolishi istisno qilinmaydi; jadval to‘liq o‘qilmasa `not_checked`. Shifrlash va saqlash muddati faqat oflayn dalilda |
| PRN-13 | `SNMP-HR-DEVICES`, `SNMP-HR-PRINTER`, `SNMP-PRT-GENERAL`, `SNMP-PRT-SUPPLIES`, `SNMP-PRT-ALERTS` | Qurilmaning o‘zi e’lon qilgan xato yoki ishlamaslik holati — `finding` (Past). `pass` faqat holatlar, ogohlantirishlar, qurilmalar, printerlar va sarf materiallari to‘liq o‘qilib barchasi sog‘lom bo‘lganda; o‘qilmagan daraja, noma’lum yoki nolga teng sig‘im (`prtMarkerSuppliesMaxCapacity` −1, −2, −3, 0) yoki kesilgan jadval — `observed`. Daraja noldan katta bo‘lsa-yu sig‘im noma’lum bo‘lsa, «kam» yoki «to‘lgan» baholanmaydi. Printer-MIB (RFC 3805) bo‘yicha sarf materialida daraja — qolgan miqdor, chiqindi idishida (receptacle) esa qolgan bo‘sh joy: idish 0 da to‘lgan, kam bo‘sh joy qolsa «to‘lishga yaqin» deb yoziladi |
| IOT-04 | `NET-REACHABILITY` (TCP port sinovi) | Ochiq TCP portlar ro‘yxati `observed`; port nomi faqat taxmin. Javobsiz port yopiq deb hisoblanmaydi |
| IOT-10 | — | Jonli holatda doim `not_checked` (bulut, DDNS, P2P va masofaviy qo‘llab-quvvatlash standart MIBda yo‘q); `iot` oflayn dalili ishlatiladi |

Qurilma qo‘shimcha tekshiruvlarga javob bermasa (hisob huquqi yo‘q, ulanib bo‘lmadi) tegishli nazorat `permission_denied` yoki `unreachable` bo‘ladi. PRN-09, PRN-10, IOT-08 va IOT-09 natijalari saqlanmaydi: siyosat natija o‘qilganda nusxaga qo‘llanadi, shu sababli tashkilot siyosatini o‘zgartirish eski auditni qayta yozmaydi.

Natijalar qurilma tafsilotida, muvofiqlik sahifasida (`checkIds` ga `PRN-05` kabi kod yoziladi) va hisobotlarda boshqa tekshiruvlar bilan bir xil yo‘l orqali ko‘rinadi. Nazoratlar jonli qurilma, ishlab chiqaruvchi API yoki real CVE ma’lumotlari bilan hali qabul qilinmagan: katalogda ular `partial` holatida.

### Printer va IT IoT sozlamalari dalili

Quyidagi maydonlar `arkon-device-evidence-v1` import faylining `printer` va `iot` bo‘limlarida qabul qilinadi (yuqoridagi «Qurilma konfiguratsiyasi dalilini import qilish» bo‘limiga qarang). Ro‘yxatda yo‘q maydon hech qachon nusxalanmaydi; mantiqiy qiymat o‘rniga matn yoki son, oraliqdan tashqari son yoki o‘zaro zid qiymat `not_checked` beradi va tafsilotsiz qoladi. Nazorat faqat uning maydonlaridan kamida biri faylda bo‘lsa chiqariladi (`PRN-COMPLETED-JOBS` va `IOT-CLOUD-SERVICE` har doim).

| Bo‘lim | Maydonlar | Nazorat |
|---|---|---|
| `printer` | `retainCompletedJobs` | `PRN-COMPLETED-JOBS` |
| | `telnetEnabled`, `ftpEnabled`, `lpdEnabled`, `rawPrintEnabled` | `PRN-LEGACY-PROTOCOLS` (PRN-05) |
| | `managementHttpsOnly` | `PRN-MANAGEMENT-CHANNEL` (PRN-06) |
| | `snmpV1V2cEnabled`, `snmpDefaultCommunityInUse` | `PRN-SNMP-CONFIG` (PRN-07) |
| | `factoryDefaultCredentialsInUse`, `managementAuthenticationRequired` | `PRN-AUTHENTICATION-CONFIG` (PRN-08) |
| | `documentStorageEncrypted`, `completedJobRetentionHours`, `maxCompletedJobRetentionHours` (butun, 0–8760) | `PRN-DOCUMENT-STORAGE` (PRN-12) |
| `iot` | `cloudServiceEnabled` | `IOT-CLOUD-SERVICE` |
| | `p2pEnabled`, `remoteSupportEnabled`, `ddnsEnabled` | `IOT-EXTERNAL-SERVICES` (IOT-10) |
| | `telnetEnabled`, `ftpEnabled`, `httpEnabled` | `IOT-LEGACY-PROTOCOLS` (IOT-06) |
| | `managementHttpsOnly` | `IOT-MANAGEMENT-CHANNEL` (IOT-05) |
| | `factoryDefaultCredentialsInUse`, `managementAuthenticationRequired` | `IOT-AUTHENTICATION-CONFIG` (IOT-07) |

Yoqilgan xizmat — `finding`; barcha maydon aniq o‘chiq (yoki xavfsiz) qiymatda — fayldagi baho `pass`; biror qiymat yetishmasa — `not_checked`. Hujjat saqlash uchun shifrlanmagan xotira yoki saqlash muddati chegaradan uzun bo‘lsa `finding`, qiymatlar qisman bo‘lsa `observed`. Import natijasi doim `observed` yoki `not_checked`; fayldagi baho `assessment` maydonida saqlanadi. Zavod hisobi haqidagi maydon faqat operator bayoni: parol sinalmaydi.

## Zaifliklar bazasi, baholar va Nuclei (VUL-01…10)

Imzolangan paket formati, manbalar va tarqatish shartlari [OFFLINE_TRUST.md](OFFLINE_TRUST.md#baholar-vendor-xabarnomalari-va-nuclei-katalogi-16-sxema-vul-03-08) da.

**`GET /api/knowledge`.** Holat: `installed`, `sequence`, `createdAt`, `ageDays`, `stale` (30 kundan eski), `dataSchemaVersion`, `advisoryCount`, `sha256` (arxiv baytlari), `contentSha256` (mazmun xeshi: delta bazasi shu bilan nomlanadi), `hasPrevious` va 1.6 paketda `updateType`, `baseSequence`, `sources` (har biri `license` va `redistribution` bilan), `nucleiTemplates` hamda `datasets`. `datasets.cvss`, `datasets.kev`, `datasets.epss` har biri `records` (soni), `source`, `url`, `date`, `ageDays` va `stale` ni beradi (KEV uchun `catalogVersion`, EPSS uchun `modelVersion` ham); paketda bo‘lmagan to‘plam `null` (noma’lum, «yo‘q» emas). Paket yo‘q bo‘lsa `installed: false` va Uzbekcha izoh qaytadi, boshqa tekshiruvlar ishlayveradi.

**`GET /api/knowledge/search?q=…&limit=…`.** `q` 2–128 belgi: `CVE-` raqami, mahsulot nomining qismi yoki `cpe:2.3:` nomi. `limit` standart 50, eng ko‘pi 200. Javob: `query`, `kind` (`cve`, `product`, `cpe`), `total`, `returned`, `truncated`, `matches[]` (`id`, `products`, `sources`, `fixes[]` — `provider`, `release`, `package`, `fixedVersion`, `vendorAdvisory`, `scores`), `bindings[]` (inventar nomi → CPE yoki MSRC mahsuloti), `base` (ketma-ketlik, sana, `stale`) va `note`. Paket yo‘q bo‘lsa `base.installed: false`. Qidiruv faqat o‘rnatilgan paketdan o‘qiydi, tarmoqqa chiqmaydi va hech narsa yozmaydi. Yozuv topilmasa bu zaiflik yo‘qligini bildirmaydi. `q` bo‘sh, 2 belgidan qisqa, 128 dan uzun yoki yaroqsiz CPE bo‘lsa `400`.

**`POST /api/knowledge/rollback`.** Faqat administrator. Oldingi paket zaxirasi bo‘lmasa yoki tekshiruvdan o‘tmasa `400`; audit faol bo‘lsa `409`. Muvaffaqiyatda yangi holat qaytadi va `knowledge.rolled_back` jurnal yozuvi qo‘shiladi.

**`GET /api/nuclei`.** `state` (`disabled`, `not_configured`, `not_installed`, `unsafe_path`, `hash_mismatch`, `unusable`, `no_catalogue`, `ready`), `message` (sozlanmagan bo‘lsa «Nuclei dasturining to‘liq yo‘li va SHA-256 xeshi Sozlamalarda belgilanmagan»), `installed`, `version`, `templates` va `settings`. Nuclei `PATH` dan **qidirilmaydi**: faqat administrator `settings.nuclei.binaryPath` (mutlaq yo‘l) va `binarySha256` (qadalgan xesh) bilan ko‘rsatgan fayl ishlatiladi; fayl oddiy fayl bo‘lishi, boshqa foydalanuvchilar yoza olmasligi va xeshi mos kelishi shart (aniqlashda ham, har bir skandan oldin ham tekshiriladi). Xesh mos kelmasa fayl ishga tushirilmaydi. Faqat `-version` so‘raladi; skaner ishga tushmaydi, hech narsa yuklab olinmaydi.

**`settings.nuclei`.** `PUT /api/settings` (admin) quyidagi maydonlarni qabul qiladi, boshqa maydon rad etiladi.

| Maydon | Qiymat | Standart |
|---|---|---|
| `enabled` | `true`/`false` | `false` |
| `rateLimit` | soniyasiga so‘rov, 1–50 | 5 |
| `concurrency` | bir vaqtdagi shablonlar, 1–10 | 2 |
| `timeoutSeconds` | umumiy vaqt chegarasi, 10–900 | 120 |
| `requestTimeoutSeconds` | bitta so‘rov vaqti, 3–60 | 10 |
| `binaryPath` | Nuclei faylining mutlaq yo‘li (`..` siz, nisbiy yo‘l rad etiladi); bo‘sh bo‘lsa Nuclei ishlatilmaydi | bo‘sh |
| `binarySha256` | shu faylning 64 belgili kichik harfli SHA-256 xeshi (yo‘l bilan birga kerak) | bo‘sh |

**Nomzod yozuvlari.** Qurilmaning `advisories[]` ro‘yxatidagi `matchStatus: candidate` yozuvlari (`source`: `offline_knowledge` yoki `nuclei`) quyidagi qo‘shimcha maydonlarni olishi mumkin.

| Maydon | Ma’nosi |
|---|---|
| `matchBasis` | `exact_version`, `numeric_version_range`, `cpe_configuration`, `cpe_range_undecided` (versiya tartibi aniq emas), `debian_package_version`, `ubuntu_package_version`, `rpm_package_version`, `nuclei_template` va boshqalar |
| `ambiguity` | `{reason, text}`: moslik nega noaniq (masalan, vendorning maxsus versiya tartibi); bo‘lsa nomzod hech qachon tasdiqlangan hisoblanmaydi |
| `vendorAdvisory` | Tuzatish chegarasi bilan kelgan vendor xabarnomasi raqami (`DSA-…`, `USN-…`, `RHSA-…`) |
| `scores` | Audit boshida pin qilingan paketdan: `cvss` (`v31`, `v40` alohida: vektor, `baseScore`, `severity`, `scoreMatchesVector`), `kev` (`listed`/`not_listed`/`unknown`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`), `epss` (`score`, `percentile`, `modelVersion`, `modelDate`, `stale`); har biri `source` va sana bilan. Paketda bo‘lmagan to‘plam `unknown` |
| `candidateRisk` | O‘qish vaqtida hisoblanadi: `priority` (`P0`…`P3`), `level`, `factors[]` (`cvss`, `kev`, `epss`, `criticality`, noaniq bo‘lsa `match`; har biri `state`, `text`, manba va sana bilan), `candidateOnly: true`, `confirmed: false` |

`risk.candidates` (`GET /api/audits/{id}`) nomzodlar ustuvorligini topilmalardan **alohida** sanaydi: `total`, `byPriority`, `kevListed`, `epssUsed`, `epssStale`, `withoutScoreData`, `versionUndecided` va doim `confirmed: 0`. KEV va EPSS faqat `candidateRisk` ustuvorligini o‘zgartiradi; ular nomzodni `finding` ga aylantirmaydi, `risk.findings`, qamrov va muvofiqlik hisobiga kirmaydi. EPSS 30 kundan eski bo‘lsa ko‘rsatiladi, lekin ustuvorlikka qo‘shilmaydi. CVSS 3.1 vektoridan qayta hisoblangan ball paketdagi ballga zid bo‘lsa, ball almashtirilmaydi, `scoreMatchesVector: false` deb belgilanadi.

**`NUCLEI-SCAN`.** Nuclei yoqilgan auditda veb-xizmatli qurilmalarda qo‘shimcha tekshiruv: o‘rnatilmagan, katalog yo‘q yoki foydalanib bo‘lmaydigan bo‘lsa `not_checked` (sabab Uzbekcha), to‘liq va toza tugasa `observed`, chala, rad etilgan satrli yoki bekor qilingan bo‘lsa `not_checked`, xato bilan tugasa `error`; hech qachon `pass` emas. Moslik `source: nuclei` nomzodi bo‘ladi, `matchBasis: nuclei_template`, dalil `nuclei_template_match` (shablon id, shablon xeshi, ko‘rib chiquvchi, sana, `exploited: false`). V2 qadamining har bir rad etilishi (auditda ruxsat yozuvi tanlanmagan yoki operator tasdiqlamagan, yozuv bekor qilingan yoki muddati o‘tgan, qurilma yozuv doirasida emas yoki istisnoda, qadam yozuvda ko‘rsatilmagan) shu qurilma uchun `outcome: not_checked` va tegishli oddiy Uzbekcha sabab beradi (ruxsat tanlanmaganda: «Xavfsiz tasdiqlash (V2) bajarilmadi: bu auditda yozma ruxsat yozuvi tanlanmagan va operator tasdiqlamagan…»); bunday qurilma uchun Nuclei dasturi **hech qachon ishga tushirilmaydi** va hech qanday so‘rov yuborilmaydi.

## Zaiflik yozuvlari, ishonchlilik, V2 ruxsati, qayta tekshirish va tarix (VUL-11…20)

Bu bo‘lim topilmalar va CVE nomzodlarining **birlashtirilgan ko‘rinishi**ni tavsiflaydi. Zaiflik yozuvi hosila ko‘rinish: u yangi topilma yaratmaydi va `risk.findings`, qamrov yoki muvofiqlik hisobini o‘zgartirmaydi. Yakunlangan audit snapshoti o‘zgarmaydi; qayta tekshiruv va «soxta topilma» qarori alohida topilma ish jarayonida saqlanadi.

**Zaiflik yozuvi (`vulnerabilities[]`).** `GET /api/audits/{id}` javobida. Kalit: qurilma kimligi (`assetId`, MAC bilan tasdiqlangan inventar identifikatori) va normallashtirilgan masala kaliti: yozuv CVE raqamini aytsa `cve:CVE-…` (port kalitga **kirmaydi**), aks holda `check:KOD` va port (`instance`), aks holda sarlavha/xabarnoma. Shu sababli: boshqa qurilma yoki boshqa CVE hech qachon birlashmaydi; bir xil tekshiruv kodi turli portlarda (`check:WEB-03`, port 80 va 8080) alohida yozuv bo‘ladi; lekin bir qurilmadagi **bir xil CVE** ning turli veb-xizmat portlaridagi dalillari (Nuclei, banner, inventar) **bitta** yozuvga birlashadi: portlar `webService.ports` da, har bir manbaning veb-porti `sources[].webPort` da yoziladi va `merge` matni buni aytadi. Bu TZ 20.1 dagi «xizmat yoki komponent nusxasi» talabini CVE kaliti uchun to‘liq bajarmaydi (CVE yozuvi qurilma darajasida, har bir port alohida yozuv emas, «soxta topilma» belgisi ham butun yozuvga tegishli). Birlashish hech narsani yopmaydi: qayta tekshirish yozuvning barcha portlarini qamraydi va yozuv faqat har bir manba yangi, yaroqli dalil bilan rad etilgandagina yopiladi. Maydonlar: `id`, `assetId`, `deviceId`, `ip`, `device`, `issueId`, `title`, `kind` (`finding` yoki `candidate`), `severity` (manbalar ichida eng yuqorisi; pasaytirilmaydi), `severityBySource`, `findingIds`, `candidateIds`, `workflowId` (ish jarayoni kaliti: birinchi topilma `id`si yoki faqat nomzod bo‘lsa yozuv `id`si; bir yozuvga bir nechta topilma birlashgan bo‘lsa, yozuv holati va «soxta topilma» belgisi faqat shu kalitdagi ish jarayonida turadi, birlashgan boshqa topilmalar o‘z holatini alohida saqlaydi), `sources[]` (har biri `label`, `type`, `origin`, `level`, `rule`, `reason`, `evidenceSha256`, `webPort`, `duplicates`), `mergedCount`, `duplicateEvidence` (aynan takroriy dalil — bir xil tur, xesh, xabarnoma **va jiddiylik** — bir marta hisoblanadi va ishonchlilikni oshirmaydi; xesh bir xil, jiddiylik boshqa bo‘lsa ikki manba bo‘ladi va yuqori jiddiylik hech qachon «takroriy» deb yashirilmaydi), `merge` (nima va nega birlashgani), `contradictions`, `context` (vendor, model, build, OS: faqat tekshiruvchiga ma’lumot sifatida ko‘rsatiladi va darajani o‘zgartirmaydi; daraja faqat jadvaldagi qoidalar bilan belgilanadi), `evidenceFingerprint` (kuzatuv vaqtiga bog‘liq bo‘lmagan mazmun belgisi), `origin`, `webService`, `confidence` va ish jarayoni bor bo‘lsa `workflow`. Hech bir manba yashirilmaydi va hech bir dalil yo‘qolmaydi.

**Ishonchlilik (`confidence`).** `level`: `confirmed` (tasdiqlangan), `likely` (yuqori ehtimolli), `tentative` (taxminiy), `unverifiable` (tekshirib bo‘lmadi), `false_positive` (soxta topilma); `label`, `rule` va oddiy Uzbekcha `reason` bilan. Qoidalar aniq va takrorlanadigan:

| Qoida | Daraja | Mazmuni |
|---|---|---|
| `R-CONFIG-READ` | `confirmed` | Konfiguratsiya o‘qilgan yoki oflayn konfiguratsiya dalili va yaroqli SHA-256 |
| `R-V2-SAFE-CHECK` | `confirmed` | Ko‘rib chiqilgan, ekspluatatsiyasiz shablon (xeshi va ko‘rib chiquvchisi bilan) yozma ruxsat va operator tasdig‘i ostida mos keldi; bu baholash haqiqiy laboratoriyada hali tasdiqlanmagan |
| `R-SELF-REPORTED` | `likely` | Qurilmaning o‘zi e’lon qilgan firmware, model yoki qo‘llab-quvvatlash sanasi imzolangan baza chegarasi bilan solishtirilgan topilmalar (`NET-02`, `NET-14`, `CAM-04`, `CAM-21`): qiymatni qurilma o‘zi aytgani uchun hech qachon `confirmed` emas |
| `R-VENDOR-FIX` | `likely` | Vendor tuzatish chegarasi (Debian/Ubuntu/RPM/MSRC) va aniq o‘rnatilgan build, xeshli inventar dalili bilan |
| `R-CHECK-TENTATIVE`, `R-TEMPLATE` | `tentative` | Tekshiruvning o‘zi taxminiy deydi, yoki shablon mosligi V2 yozuvisiz |
| `R-VERSION-ONLY`, `R-IMPORT` | `tentative` | Faqat versiya mosligi (hech qachon `tentative` dan yuqori emas) yoki import qilingan, tasdiqlanmagan da’vo |
| `R-NO-EVIDENCE`, `R-TRUNCATED`, `R-UNDECIDED`, `R-UNKNOWN`, `R-CONFLICT` | `unverifiable` | Dalil yo‘q, yaroqsiz, kesilgan; moslik noaniq; noma’lum qiymat; vendor jadvali versiya moslikka zid |
| `R-DEMO` | `unverifiable` | Namuna (fixture) ma’lumot haqiqiy dalil emas va hech qachon yuqori daraja olmaydi |
| `R-OPERATOR` | `false_positive` | Operator belgisi; avtomatik daraja `confidence.automatic` da saqlanadi |

Yozuvda bir nechta manba bo‘lsa eng kuchlisi darajani belgilaydi, kuchsizlari ro‘yxatda qoladi; ikki versiya manbasi bir-birini tasdiqlamaydi.

**«Soxta topilma» belgisi.** `PATCH /api/audits/{id}/findings/{findingId}` ga `status: "false_positive"` bilan **majburiy** `falsePositiveReason` (10–2000 belgi) yuboriladi; `falsePositiveReason` boshqa holat bilan yuborilsa `400`. Saqlanadi: `falsePositive {reason, by, at}` (muallif va sana serverdan), holatdan chiqilganda eski belgi `falsePositiveHistory` ga o‘tadi. Dalillar o‘chirilmaydi; yozuvda `confidence.level = false_positive`, dastlabki hisoblangan daraja `confidence.automatic` da. Belgi keyingi auditlarga o‘zi qo‘llanmaydi; tarixda ko‘rinadi. `workflowId` faqat nomzod bo‘lgan yozuvlar uchun ham ishlaydi.

**Yozma ruxsat yozuvlari (V2).** `GET /api/v2-permissions` → `{items[], now}`. `POST /api/v2-permissions` (faqat admin) tanasi: `grantedBy` (kim ruxsat bergan), `documentRef` (hujjat raqami/sanasi), `scope` (manzil, CIDR yoki oraliq ro‘yxati), `exclusions` (ixtiyoriy), `expiresAt` (kelajakdagi vaqt, vaqt mintaqasi bilan, ko‘pi bilan 365 kun). Boshqa maydon, `level` ≠ `V2` yoki ekspluatatsiya (E) rad etiladi. Javobda `id` (`v2p-…`), `steps` (hozir faqat ko‘rib chiqilgan Nuclei shablon tekshiruvi), `createdAt`, `createdBy`, `revokedAt`. `POST /api/v2-permissions/{id}/revoke` (admin) yozuvni bekor qiladi. Yozuvlar faqat shu API orqali o‘zgaradi: `PUT /api/settings` ularni qabul qilmaydi. Yaratish va bekor qilish hodisalari jurnalda (`v2permission.created`, `v2permission.revoked`).

**Auditda V2.** `POST /api/audits` ga ixtiyoriy `safeConfirmation: {permissionId, confirmed: true}` qo‘shiladi. V2 faqat quyidagilar birga bo‘lsa bajariladi: yozuv mavjud, bekor qilinmagan va muddati tugamagan; operator shu auditda `confirmed: true` yuborgan; Nuclei yoqilgan va tayyor. Har bir qurilma va qadam uchun yozuv doirasi, istisnolari va muddati **ishlatilgan paytda** qayta tekshiriladi. Shartlardan biri bajarilmasa qadam o‘tkazib yuboriladi (`NUCLEI-SCAN` — `not_checked`, sababi oddiy Uzbekcha), audit davom etadi va hech nima yuborilmaydi. Shartlari buzilgan so‘rov (noma’lum, bekor qilingan, tasdiqsiz yoki Nuclei o‘chiq) `400` bilan rad etiladi. Natijada `safeConfirmation` ning kim, qaysi hujjat va kim tasdiqlagani dalil tafsilotida qoladi; parol yoki sir saqlanmaydi. Eslatma: `tasdiqlangan` (`R-V2-SAFE-CHECK`) daraja V2 ruxsati, auditdagi operator tasdig‘i **va** Nuclei o‘rnatilgan, yoqilgan hamda yo‘li va SHA-256 qadalgan bo‘lishini talab qiladi (VUL-07); bulardan biri bo‘lmasa shablon mosligi faqat `taxminiy` (`R-TEMPLATE`) bo‘lib qoladi. Bu baholash haqiqiy Nuclei va qurilmalarda hali sinalmagan.

**Qayta tekshirish.** `POST /api/audits/{id}/findings/{findingId}/retest` (admin, auditor). Tana: `authorization {confirmed: true, expiresAt}` (kelajakdagi muddat), ixtiyoriy `credentialIds[]` (hisob bilan o‘qiladigan topilmalar uchun; scope ichidagi hisob majburiy) va V2 shablon manbasi uchun ixtiyoriy `safeConfirmation`. Faqat shu qurilmadagi shu topilmani yaratgan tekshiruvlar qayta bajariladi (mumkin bosqichlar: tarmoq, hisob bilan o‘qish, oflayn CVE solishtirish, ko‘rib chiqilgan shablon). Qurilma asl audit doirasida bo‘lishi va hozirgi istisnolarda bo‘lmasligi shart; audit yoki boshqa qayta tekshiruv ishlayotgan bo‘lsa `409`. Natija `retest` yozuvi (`outcome`: `closed`, `present`, `insufficient`; `reason`, `sources[]`, `evidence[]`, `identity`, `networkRequests`, `sha256`) bo‘lib topilma ish jarayonining `retests[]` ro‘yxatiga qo‘shiladi va `workflow` bilan qaytadi; audit snapshoti o‘zgarmaydi. Qoidalar: topilma faqat uni yaratgan tekshiruvning **yangi, yaroqli «pass» dalili** (to‘g‘ri SHA-256, kesilmagan, qurilma kimligi tasdiqlangan) bilan yopiladi (`closed`, holat `resolved`); topilma yana aniqlansa `present` (holat `reappeared` yoki `remediation`); dalil yetarli bo‘lmasa — javob bermagan, o‘qilmagan, tekshiruv qayta bajarilmagan, boshqa port, noma’lum yoki kimligi tasdiqlanmagan qurilma, qo‘llab-quvvatlanmagan topilma turi, shablon hech narsa topmagani — `insufficient` va topilma ochiq qoladi. Yo‘qlik hech qachon `pass` emas. CVE nomzodi (versiya mosligi) faqat paket/operatsion tizim (`KNOWLEDGE-MATCH`) va veb-banner (`WEB-08`) turlari uchun yopilishi mumkin va faqat shu mahsulot qayta o‘qilgan, imzolangan baza uni aniq solishtirgan (`products[].checked: true`; noaniq CPE bog‘lanishi, qo‘llab-quvvatlanmaydigan versiya, kesilgan mahsulot yoki nomzod ro‘yxati `checked: false`/`productsTruncated`/`candidatesTruncated` beradi), versiyasi o‘zgargan va nomzod yana topilmagan bo‘lsa; dastur (Windows), kamera, printer va IoT firmware nomzodlari, shablon nomzodlari hamda tarmoq siyosatidan hosil bo‘lgan topilmalar (masalan, `NET-07`) alohida qayta tekshirilmaydi va doim `insufficient` bo‘ladi (interfeys buni qayta tekshirish oynasida aytadi). Yopilgan natija «soxta topilma» belgisi qo‘yilgan topilmaning holatini `resolved` ga o‘tkazsa, belgi o‘chirilmaydi: `falsePositiveHistory` ga ko‘chadi.

**Zaifliklar tarixi.** `GET /api/vulnerabilities?assetId=…` yoki `?cve=CVE-YYYY-NNNN`. Javob `items[]`: `state` (`open`, `closed`, `reopened`, `not_seen`), `seenCount`, `reopenedCount`, `firstSeen`, `lastSeen`, `closed`, `lastClosed`, `falsePositive`, `events[]` (`first_seen`, `seen`, `seen_again`, `reopened`, `closed`, `not_seen`, `retest`). Tarix saqlangan audit snapshotlaridan va topilma ish jarayonidan quriladi. *Mavjudlik*: yozuvni o‘z ichiga olgan har qanday audit (jonli, import, oflayn konfiguratsiya) `first_seen`/`seen`/`seen_again`/`reopened` hodisasini beradi; namuna (demo) va qo‘shni jadval auditlari tarixga kirmaydi. *Yo‘qlik* faqat **jonli** auditda va faqat audit tugagan holatda (`complete`, `stopped`, `failed`, `interrupted`; ishlab turgan yoki holati noma’lum audit hisobga olinmaydi) hamda qurilma shu auditning qurilmalari orasida bo‘lsa baholanadi; import va oflayn konfiguratsiya auditi yo‘qlikni hech qachon ko‘rsatmaydi. Yopilishni auditning to‘liq tugaganligi emas, aynan shu manbalar uchun yangi dalil hal qiladi: yozuvning **har bir** manbasi qayta tekshiruv bilan bir xil sinovdan o‘tishi kerak (topilmani yaratgan tekshiruv yaroqli SHA-256 li, kesilmagan yangi «pass» natijasi bergan; versiya mosligi uchun mahsulot qayta o‘qilgan, imzolangan baza uni **aniq solishtirgan** (`KNOWLEDGE-MATCH` yoki `WEB-08` dalilida shu mahsulot qatorida `checked: true`) va versiyasi o‘zgargan) — shunda `closed`. Aks holda (qurilma qamrab olinmagan, tekshiruv bajarilmagan, dalil yaroqsiz yoki kesilgan, mahsulot o‘qilmagan, baza mahsulotni solishtira olmagan — noaniq CPE bog‘lanishi yoki qo‘llab-quvvatlanmaydigan versiya (`checked: false`), mahsulot yoki nomzodlar ro‘yxati kesilgan, shablon hech narsa topmagani, `checked` belgisi yo‘q eski dalil) hodisa `not_seen` bo‘ladi: tuzatilgani isbotlanmaydi. Qayta tekshiruv `closed` natijasi ham yopilish hodisasini beradi; yopilgandan keyin yozuvni yana o‘z ichiga olgan audit `reopened` hodisasini beradi.

**Eskirgan baza.** `settings.knowledgeStaleDays` (1–365, standart 30). `GET /api/knowledge` javobida `baseState`: `state` (`fresh`, `stale`, `absent`, `unknown`), `stale`, `date`, `createdAt`, `sequence`, `ageDays`, `staleAfterDays` va oddiy Uzbekcha `text`. Baza yo‘q (`absent`), sanasi o‘qilmasa yoki ma’lumot sanasi hozirgi (audit boshlanishi) vaqtdan bir sutkadan ko‘proq **kelajakda** bo‘lsa (kompyuter soati yoki paket sanasi noto‘g‘ri) holat `absent`/`unknown` bo‘ladi, hech qachon yangi hisoblanmaydi; `unknown` holatda ham ogohlantirish chiqadi: sahifa sarlavhasi ostidagi bannerda (Bosh sahifaning tasdiqlangan kompozitsiyasi o‘zgarmagan, shu sababli u yerda «Navbatdagi ishlar» ro‘yxatida alohida qator bo‘ladi). Saqlangan audit snapshotida `knowledgeBase` (yoshi **audit boshlanishi** vaqtida hisoblangan, `risk.knowledgeBase` va `checkMetrics.knowledgeBase` da qisqartirilgan) va `knowledgeVersion` bor; hisobotlarda baza sanasi va eskirgan bo‘lsa cheklov yoziladi. Bu maydon bo‘lmagan eski auditlar uchun `knowledgeBase` o‘qilganda `knowledgeVersion` va audit boshlanishi bo‘yicha hisoblanadi va **standart 30 kunlik chegara** ishlatiladi (o‘sha paytdagi sozlama saqlanmagan); yangi auditlarda esa audit vaqtidagi sozlama snapshotda qotib qoladi va keyin sozlama o‘zgarsa ham o‘zgarmaydi.

**Ichki veb-xizmatlar (`webServices`).** Audit snapshotida: `services[]` (qurilma, port, sxema, aniqlangan yoki yo‘q, WEB-* natijalar soni `pass`/`finding`/`observed`/`notApplicable`/`notChecked`, bog‘langan zaiflik yozuvlari), `total`, `withFindings`, `withCandidates`, `unplaced[]` va **`notCovered[]`**: doim ilova mantig‘i, login’dan keyingi sahifalar, buzuvchi sinovlar va Nuclei’ning hech narsa topmagani isbot emasligi; dinamik: import natijasi, javobi o‘qilmagan xizmatlar, Nuclei bajarilmagan qurilmalar, kesilgan ro‘yxat. Ko‘rinish faqat snapshotdan olinadi va hech narsa tekshirmaydi.

## Xavf modeli, muhimlik, himoya choralari, reyestr, tarix va qayta baholash (RISK-01…16)

Xavf bitta hujjatlashtirilgan, deterministik formula bilan hisoblanadi (algoritm `arkon-matrix-2.0`). Bir xil kirish har doim bir xil natija beradi; faqat himoya chorasining amal qilish muddati uchun hisoblash paytining vaqti qo‘llanadi. CVSS texnik bahosi o‘zgarmaydi va formulaga aralashtirilmaydi (RISK-02). Noma’lum omil (belgilanmagan muhimlik, KEV/EPSS ma’lumotining yo‘qligi, noma’lum ochiqlik) hech qachon xavfni pasaytirmaydi. Yakunlangan audit snapshoti o‘zgarmaydi: operator yozuvlari (muhimlik, ochiqlik, himoya chorasi) shifrlangan omborning alohida to‘plamlarida (`riskasset`, `mitigation`, `reassessment`) saqlanadi va faqat **o‘qish vaqtida** qo‘llanadi.

**Formula.** `ta’sir = max(texnik jiddiylik, operator belgilagan muhimlik)`. `ehtimol`: topilma/nomzod CISA KEV ro‘yxatida bo‘lsa eng yuqori («Juda yuqori»); bo‘lmasa EPSS oralig‘i (≥0,5 → Juda yuqori, ≥0,1 → Yuqori, ≥0,01 → O‘rta, undan past → Past); ikkalasi ham yo‘q bo‘lsa «O‘rta» va baho `provisional` (dastlabki). Operator qurilmani internetga ochiq deb belgilasa ehtimol +1. Himoyasiz daraja `matritsa[ehtimol][ta’sir]` (4×4). Yaroqli, muddati o‘tmagan, bekor qilinmagan himoya chorasi ehtimolni −1 qiladi; `unmitigatedLevel` va `mitigated` natijada birga yoziladi. 30 kundan eski yoki yaroqsiz EPSS qiymati hisobga olinmaydi va omilda sababi (`state: "stale"`) yoziladi. Ustuvorlik: Kritik P0, Yuqori P1, O‘rta P2, Past P3; muddat siyosatdagi `remediationDays`dan.

**Tarmoq ochiqligi (RISK-05).** Faqat operator belgisi (`internetFacing`) ehtimolni o‘zgartiradi. Audit kompyuteridan xizmat ko‘rinishi (`tcp_connect` dalili) omilda `reachable` sifatida **og‘irliksiz** yoziladi, chunki bu internetdan ochiqlik emas. VLAN, topologiya yoki segmentatsiya dalilidan ochiqlik avtomatik chiqarilmaydi.

| Endpoint | Amal | Vakolat |
|---|---|---|
| `GET /api/risk/model` | Formula (`id`, `steps[]`, `factors[]` og‘irliklari, `matrix`, `priorities`, `defaults`), `fingerprint` (modelning SHA-256), `categories[]` | Auth |
| `GET /api/risk/assets` | `{items[], groups[]}`: operator belgilagan muhimlik va ochiqlik (`kind`: `device` yoki `group`) | Auth |
| `PUT /api/risk/assets/{kind}/{key}` | `device`: inventardagi `assetId`; `group`: qurilma turi (`server`, `workstation`, …). Tana: `criticality` (`Past`, `O‘rta`, `Yuqori`, `Kritik` yoki `null` = belgilanmagan), `internetFacing` (`true`, `false`, `null`; faqat qurilma), `reason` (5–500 belgi; qiymat belgilanganda majburiy). Muallif, sana va sabab saqlanadi, o‘zgarish tarixi yoziladi | Admin, auditor |
| `GET /api/risk/mitigations` | Barcha himoya choralari, har biri `state` bilan: `active`, `expired`, `revoked`, `not_started`, `invalid` | Auth |
| `POST /api/risk/mitigations` | Tana: `auditId`, `recordId` (shu auditdagi zaiflik yozuvi), `description` (10–1000), `evidenceRef` (3–500, dalil havolasi), `expiresAt` (kelajakda, ko‘pi bilan 366 kun). Muallif va sana serverdan | Faqat admin (xavfni pasaytiradi) |
| `POST /api/risk/mitigations/{id}/revoke` | Tana: `reason` (5–500). Chora saqlanadi, lekin xavfni pasaytirmaydi. Bekor qilish vaqti (`revokedAt`) serverdan olinadi, mijoz uni bera olmaydi; baho `revokedAt` dan oldingi paytga qo‘yilsa, chora o‘sha paytda amalda hisoblanadi | Admin, auditor |
| `GET /api/audits/{id}/risk` | Joriy ko‘rinish: `algorithm`, `inputs` (SHA-256 va sonlar), `basis`, `findings{id→risk}`, `records{id→risk}`, `summary`, `devices[]` (har bir qurilma: `assetId`, `criticality{level,name,source,by,at,reason,group}` — `source`: `device`, `group` yoki `policy`; `internetFacing`; `suggestion`), `differsFromStored`, `mitigations`, `versions[]`, `terminal` | Auth |
| `GET /api/audits/{id}/risk/register` | Xavf registri (quyiga qarang) | Auth |
| `GET /api/risk/history?assetId=` | Saqlangan snapshotlardan xavf tarixi (quyiga qarang) | Auth |
| `GET /api/audits/{id}/reassessments`, `/{version}` | Qayta baholash versiyalari | Auth |
| `POST /api/audits/{id}/reassessments` | Tana: `reason` (10–500), ixtiyoriy `refreshScores` (`true`: o‘rnatilgan imzolangan paketdagi KEV/EPSS ballari; paket yoki ballar to‘plami bo‘lmasa `400`). Faqat yakunlangan audit; baho asosi o‘zgarmagan bo‘lsa `400` (versiya yaratilmaydi) | Admin, auditor |
| `GET /api/audits/{id}/report?type=risk_register` | Xavf registri hisoboti (PDF, DOCX, XLSX, HTML, CSV, JSON) | Auth |

**Muhimlik (RISK-03).** Standart qiymat «belgilanmagan»: u hech qachon taxmin qilinmaydi va baho `provisional` bo‘lib qoladi. Qurilma qiymati guruh qiymatidan, guruh qiymati siyosatdagi `assetCriticality` dan ustun. `devices[].suggestion` qurilma o‘z e’lon qilgan turidan (domen kontrolleri, kamera, NVR, printer, ish stansiyasi) hosil bo‘lgan **taklif**; u hech qachon o‘zi qo‘llanmaydi va faqat operator saqlagandan keyin hisobga olinadi.

**Omillar (RISK-01, 04, 05, 06).** `risk.factors[]` har bir omil uchun `id` (`severity`, `criticality`, `kev`, `epss`, `default`, `exposure`, `mitigation`), `label`, `state` (`used`, `unknown`, `assumed`, `internet`, `reachable`, `internal_declared`, `none`, `active`, `invalid`, `revoked`, `not_started`, `expired`, `listed`, `stale`), `axis` (`impact` yoki `likelihood`), `mode`, `weight` va oddiy Uzbekcha `text` beradi. Topilmada (`finding.contextRisk`) va zaiflik yozuvida (`record.risk`) bir xil tuzilma.

**Snapshotdagi `risk`.** `version`, `algorithm{id, fingerprint}`, `inputs` (audit saqlangan paytda qo‘llangan operator yozuvlari: SHA-256 va sonlar), `basis` (qayta baholash asosini solishtirish uchun: algoritm, siyosat, bilim paketi, muhimlik, ochiqlik, himoya choralari barmoq izlari), `highest`, `counts`, `provisional`, `mitigated`, `candidates`. CVE nomzodlari alohida sanaladi va topilmalar hisobiga kirmaydi.

**Reyestr (RISK-14).** `{audit, asOf, algorithm, policyVersion, items[], summary, truncated, note}`. `items[]`: `recordId`, `assetId`, `device`, `ip`, `title`, `issueId`, `kind` (`finding` yoki `candidate`), `candidateOnly`, `severity`, `confidence`, `risk` (`level`, `unmitigatedLevel`, `priority`, `provisional`, `mitigated`, `recommendedDays`), `riskBasis` (`current` yoki `stored`), `factors[]`, `status` (`open`, `in_progress`, `mitigated`, `accepted`, `accepted_expired`, `resolved`, `false_positive`) va `statusLabel`, `owner`, `ownerMissing`, `dueDate`, `overdue`, `accepted`, `mitigations[]`, `workflowId`. Mas’ul yoki muddat kiritilmagan bo‘lsa `null` va `ownerMissing: true`; hech narsa o‘ylab topilmaydi. `levelLowered` (himoya chorasi darajani haqiqatan pasaytirdimi). `statusLabel` himoya chorasi amalda bo‘lganda ikki xil: «Himoya chorasi bilan pasaytirilgan» (daraja pasaygan) yoki «Himoya chorasi amalda, daraja o‘zgarmagan». `summary`: `total`, `byStatus`, `openByLevel` (ochiq va himoya chorasi amalda bo‘lgan yozuvlar joriy darajasi bo‘yicha: himoyalangan yozuv yopilgan hisoblanmaydi), `openUnassessed`, `overdue`, `ownerMissing`, `provisional`, `mitigated` (himoya amalda), `mitigatedLowered` (darajasi pasaygan), `accepted`. Hisobot qatorlari shu tuzilmadan olinadi (`risk_register` turi; sarlavhalar «Qurilma», «Joriy daraja», «Himoyasiz daraja», «Ustuvorlik», «Dastlabki baho», «Holat», «Mas’ul», «Muddat», «Himoya chorasi», …).

**Tarix (RISK-15).** `GET /api/risk/history` javobi: `series{live, import, offline_config}` (har biri audit bo‘yicha nuqtalar: `auditId`, `at`, `counts` (daraja bo‘yicha), `highest`, `partial`, `provisional`, `mitigated`, `algorithm`, `coverage`, `reassessments[]`), `devices[]` (`assetId`, `origins{…}` shu qurilma ro‘yxatga olingan auditlar bo‘yicha), `audits`, `excluded{demo}`, `note`. `?assetId=` faqat `devices[]` ni shu bitta qurilmaga toraytiradi (noma’lum `assetId` uchun `devices` bo‘sh); `series` har doim saqlangan auditlarning to‘liq ro‘yxati bo‘lib qoladi: mijoz qurilma ro‘yxatga olinmagan auditni bo‘shliq sifatida ko‘rsatadi (nol nuqta emas). Qurilma panelidagi grafik `series` ni vaqt o‘qi sifatida, `devices[].origins` ni qiymat sifatida ishlatadi. Faqat saqlangan snapshot va saqlangan qayta baholash versiyalaridan olinadi; hech narsa qayta hisoblanmaydi va yo‘q nuqta interpolyatsiya qilinmaydi. Namuna (demo) auditlar kiritilmaydi; jonli audit, import va oflayn konfiguratsiya alohida. Algoritm nuqtalar orasida farq qilsa, mijoz buni ko‘rsatadi.

**Qayta baholash (RISK-16).** `POST /api/audits/{id}/reassessments` audit snapshotini o‘zgartirmaydi: yangi versiya (`version`, `by`, `at`, `reason`, `algorithm`, `policyVersion`, `inputs`, `basis`, `findings`, `records`, `changes[]`, `summary`) alohida saqlanadi. Versiya faqat baho asosi (algoritm, siyosat versiyasi, bilim paketi, muhimlik, ochiqlik, himoya choralari) oxirgi versiyadan yoki asl baholashdan farq qilsa yaratiladi.

## Ulanish usullari, hisob turi va vakolat (CON-02…09)

ARKON operator ruxsat bergan usullardan **eng kuchlisini bir marta** tanlaydi (`connection_methods.select`): Windows uchun Kerberos, so‘ng Negotiate, so‘ng NTLM (standart: `negotiate`); SSH uchun ochiq kalit, so‘ng parol (faqat omborda saqlangan maxfiy qiymatga mos usullar); Active Directory uchun faqat tekshirilgan LDAPS (oddiy bind). Muvaffaqiyatsiz urinishdan keyin zaifroq usulga, boshqa hisobga, ikkinchi parolga yoki himoyasi pasaytirilgan sozlamaga o‘tilmaydi. Hech qachon ishlatilmaydi va hisob saqlanayotganda rad etiladi: Windows `basic`, `digest`, `credssp`, `http`; SSH `none`, `keyboard-interactive`, `agent`; AD `ldap`, `ntlm`, `anonymous`. Har bir Windows seansi `-UseSsl` bilan ochiladi, `-Authentication` qiymati tanlangan usuldan olinadi va skript uni Kerberos, Negotiate yoki NtlmDomain bilan solishtiradi. Huquq oshirishga urinilmaydi (sudo, runas, delegatsiya yo‘q).

| Endpoint | Amal | Vakolat |
|---|---|---|
| `GET /api/connection-methods` | `{kinds{windows, ssh, ad: {methods[{id, label, note, strength}], refused[{id, reason}], protocol, defaultPort}}, accountTypes, rule}`; faqat o‘qish, sirlarsiz | Admin, auditor, viewer |
| `POST /api/vault` (qo‘shimcha maydonlar) | `allowedMethods[]` (Windows: `kerberos`, `negotiate`, `ntlm`; SSH: `publickey`, `password`; bo‘sh yoki yo‘q = standart), `accountType` (`domain` yoki `local`; foydalanuvchi nomi shakliga mos bo‘lishi kerak, AD uchun faqat `domain`), `transport` (Windows uchun faqat `https`). Taqiqlangan usul yoki `http` transport `400` bilan rad etiladi; `null` yoki `[]` sozlamani standartga qaytaradi | Admin |

**Ulanish yozuvi (`device.connections[]`).** Har bir urinish uchun bitta yozuv, o‘z dalil yozuvi (`evidence`: `kind: "connection_method"`, SHA-256) bilan: `kind`, `protocol` (`WinRM HTTPS · CIM`, `SSH`, `LDAPS`), `port`, `status` (`connected`, `failed`, `not_attempted`), `method` va `methodLabel` (tanlangan usul), `allowedMethods[]`, `allowedByDefault`, `refusedMethods[]` (so‘ralgan, lekin rad etilgan), `neverUsed[]`, `noDowngrade: true`, `selectionRule`, `accountType` va `accountTypeLabel` (CON-06; `domain`, `local` yoki `unknown`) hamda `accountTypeSource` (`operator`, `username_form`, `protocol`, `evidence`, `unresolved`), `environment` (CON-02: `domain`, `workgroup` yoki `unknown` — Windows uchun qurilmaning o‘z kompyuter yozuvidan, AD uchun LDAPS ulanishidan; taxmin qilinmaydi), `credentialId`, `failure` va `privilege`. Yozuvda foydalanuvchi nomi, parol yoki kalit **yo‘q**. Ulanish yozuvi hech qachon `observed` natijali tekshiruv emas.

**Xato sababi (`failure`, CON-09).** `code`, `label`, `cause`, `advice` (oddiy Uzbekcha, qat’iy matn), `determinable`, `stage`, hamda mavjud bo‘lsa `port`, `hresult`, `ldapSubcode`, `observedBy`, `errorType`. Sabab tartibi: audit o‘zining TCP tekshiruvi (`probe_tcp`, faqat Windows xatosidan keyin, shu IP va port), so‘ng HRESULT, so‘ng xabar shabloni; hech biri aniqlamasa `unknown` va `determinable: false` («sabab aniqlanmadi»), taxmin qilinmaydi. Xom istisno matni saqlanmaydi. Kodlar: tarmoq va port (`dns`, `tcp_refused`, `tcp_timeout`, `timeout`), TLS (`tls_certificate`, `tls_handshake`, `tls_name_invalid`), protokol (`protocol`, `winrm_unavailable`), hisob (`auth_failed`, `auth_method_rejected`, `access_denied`, `account_locked`, `account_expired`, `account_disabled`, `logon_restricted`), SSH host kaliti (`host_key_unknown`, `host_key_mismatch`, `known_hosts_missing`), saqlangan hisob sozlamasi (`credential_incomplete`, `key_unreadable`, `method_unavailable`) va `unknown`. Hisob sababli xatolar tekshiruv natijasida `permission_denied`, hech narsa yuborilmagan sozlama bosqichidagilari `not_checked` (`key_unreadable` — `error`), qolganlari `error`; hech biri `pass` emas.

**Samarali vakolat (`privilege`, CON-07).** `level`: `full` («To‘liq»), `limited` («Cheklangan»), `unknown` («Noma’lum»), `label`, `text`, `answered`, `denied`, `undecided`, `affected[]` (vakolat sabab bo‘lgan tekshiruvlar, ko‘pi bilan 40) va `note`. Faqat shu ulanishda bajarilgan faqat o‘qiladigan tekshiruvlar natijasidan: biror o‘qish ruxsat yetishmagani uchun rad etilsa `limited`; javobsiz yoki hal bo‘lmagan o‘qish bo‘lsa yoki hech narsa o‘qilmagan bo‘lsa `unknown`; barcha o‘qishlar javob bergan bo‘lsagina `full`. `full` hisobning boshqa huquqlari (guruh a’zoligi, imtiyozlar) tasdiqlangani degani emas: daraja bajarilgan o‘qishlardan xulosa, hisobning haqiqiy huquqlarini (guruh, token, UAC, sudo) o‘qish emas; shu sabab CON-07 `partial`. Texnik hisobotda «Ulanish usuli va hisob vakolati» va «Vakolat sabab bo‘lgan cheklovlar» jadvallari chiqadi.

**CON-12.** Imzolangan dalil eksporti bilan ixtiyoriy Local Collector keyingi versiyaga qoldirilgan; bu ishda formati ham, kodi ham qo‘shilmadi va endpoint yo‘q.

## Tarmoq siyosati: tasdiqlangan inventar, xizmatlar va segmentatsiya

`GET/PUT /api/policy` (yoki Sozlamalar → Siyosat va mezonlar → «Tarmoq siyosati») uchta ixtiyoriy maydonni saqlaydi. Audit faqat faktlarni yozadi (manzil, qo‘shnilar jadvalidagi MAC, ochiq TCP portlar, port tekshiruvi to‘liqligi); siyosat audit boshlanishida olinadi, audit nuqtalarida hamda import paytida nusxaga tatbiq etiladi va saqlangan natijaga siyosat versiyasi yoziladi (saqlangan natija keyin qayta baholanmaydi). Siyosat bo‘sh bo‘lsa NET-01, NET-07 va NET-09 `not_checked` bo‘lib qoladi.

| Maydon | Shakl | Natija |
| --- | --- | --- |
| `approvedInventory` (NET-01) | `[{"ip": "10.1.0.5", "mac": "aa:bb:cc:00:11:22", "name": "…", "owner": "…"}]`, 5000 tagacha; `ip` yoki `mac` kerak | Ro‘yxatda bor — `pass`; yo‘q — `finding` («noma’lum», zararli emas); MAC kuzatilmasa yoki boshqa bo‘lsa mos ravishda `not_checked` / `finding` |
| `serviceAllowlist` (NET-07) | `{"default": [22, 443], "byCategory": {"printer": [631, 9100]}}` | Ruxsat etilmagan ochiq TCP port — har bir port uchun `finding`; har bir so‘ralgan port javob bergan (ochiq yoki rad etilgan) va ortiqcha port yo‘q — `pass` (faqat javob bergan portlar uchun); tur ro‘yxati yo‘q, tekshiruv to‘liq emas yoki biror port javob bermagan (timeout) / xato bergan — `not_checked` |
| `segmentation` (NET-09) | `{"zones": [{"name": "ofis", "cidrs": ["10.1.0.0/24"]}], "forbidden": [{"from": "ofis", "to": "server", "ports": [3389]}]}` | Audit kompyuteri turgan zonadan taqiqlangan port ochiq kuzatildi — `finding`; kuzatilmadi — `observed` (hech qachon `pass` emas); zona noaniq, taqiqlangan port so‘rovda yo‘q yoki u javob bermagan (timeout) / xato bergan — `not_checked` (javobsiz port yopiq deb hisoblanmaydi) |

MAC audit kompyuterining mahalliy qo‘shnilar jadvalidan (Linux `/proc/net/arp`, Windows IP Helper) olinadi va faqat shu segmentdagi manzillar uchun mavjud; jadvalda yo‘q manzil MACsiz qoladi. Jadval har bir javob bergan qurilma tekshirilgandan **keyin** o‘qiladi (tekshiruvning o‘zi OS ga manzilni aniqlatadi), shuning uchun MAC kesh holatiga bog‘liq emas. Linux `/proc/net/arp` eskirgan yozuvni yangisidan ajratmaydi, shu sabab holat yozilmaydi. Bu so‘rov tarmoqqa paket yubormaydi. Eslatma: avval faqat IP bo‘yicha (`ip_only`) saqlangan qurilma MAC bog‘lana boshlagach, inventarda bir martalik `ip_mac` identifikatoriga o‘tadi; eski yozuv eskirgan yozuv bo‘lib qoladi.

## Audit tayyorgarligi

Audit boshida natijaga `preflight` yoziladi: faol IPv4 adapterlar, standart marshrut (Linux; boshqa tizimda `unknown`), scope manzillarining mahalliy segmentga tegishli/yo‘nalishli/o‘z manzili bo‘yicha sonlari, scope ichidagi hostnamelar, istisnolar va vakolat muddati. Ogohlantirishlar hodisa jurnaliga yoziladi va auditni to‘xtatmaydi; scope va vakolat qoidalari o‘zgarmaydi.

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
| `printer` | `retainCompletedJobs` mantiqiy qiymat; eskirgan protokollar, boshqaruv kanali, SNMP, autentifikatsiya va hujjat saqlash maydonlari [Printer va IT IoT sozlamalari dalili](#printer-va-it-iot-sozlamalari-dalili) jadvalida | Yakunlangan chop etish ishlarini saqlash va PRN-05, 06, 07, 08, 12 uchun qurilmaning o‘z sozlamalari |
| `iot` | `cloudServiceEnabled` mantiqiy qiymat; tashqi xizmatlar, eskirgan protokollar, boshqaruv kanali va autentifikatsiya maydonlari xuddi shu jadvalda | Bulut xizmati va IOT-05, 06, 07, 10 uchun qurilmaning o‘z sozlamalari |
| `nvr` | `fixed_days` rejimida `configuredRetentionDays` 1–2 147 483 647 oralig‘idagi butun son. `capacity_based` rejimida kun qiymati berilmaydi. `unknown` noma’lum holatni bildiradi | Yozuvni saqlash rejimi va sozlangan muddat |
| `recorder` | NVR/DVR kanallari, yozuv, disklar, amaldagi saqlash muddati, administrator hisoblari, jurnal, zaxira va NTP. Maydonlar [Kamera va NVR sozlamalari dalili](#kamera-va-nvr-sozlamalari-dalili) jadvalida | CAM-09, 15, 16, 18, 19, 20, 22, 23 uchun qurilmaning o‘z sozlamalari |
| `camera` | Eskirgan protokollar, oqim himoyasi, boshqaruv kanali, zavod hisobi, bulut/P2P, administrator hisoblari, jurnal, zaxira va NTP. Maydonlar xuddi shu jadvalda | CAM-06, 07, 11, 13, 15, 16, 17, 22, 23 uchun qurilmaning o‘z sozlamalari |

`network` bo‘limi quyidagi qo‘shimcha maydonlarni ham qabul qiladi. Nazorat faqat uning maydonlaridan kamida biri faylda bo‘lsa chiqariladi; mantiqiy qiymat o‘rniga matn, son yoki noaniq ro‘yxat `not_checked` beradi. Dalil faqat sonlarni saqlaydi (server nomlari va sirlar saqlanmaydi).

| Nazorat | Maydonlar | Baholash |
| --- | --- | --- |
| NET-10 vaqt | `ntpServers` (0–16 ta matn), `ntpSynchronized` | Serversiz — `finding`; server bor va sinxron — `pass`; sinxron emas — `finding`; sinxronlik ko‘rsatilmagan — `observed` |
| NET-11 jurnal | `loggingEnabled`, `syslogServers` | O‘chirilgan — `finding`; yoqilgan va masofaviy server bor — `pass`; faqat mahalliy — `observed` |
| NET-12 zaxira | `configBackupEnabled`, `lastConfigBackupAt` (sana, kelajakda bo‘lmasin) | O‘chirilgan — `finding`; yoqilgan — `observed` (hech qachon `pass` emas: nusxa yangiligi va tiklanishi tekshirilmaydi) |
| NET-13 boshqaruv tarmog‘i | `managementVlanId`, `userVlanIds` (1–4094), `managementAclBound` | Boshqaruv VLAN foydalanuvchi VLANlarida bor — `finding`; alohida va ACL biriktirilgan — `pass`; aks holda `observed` |
| NET-15 kirish va vakolat | `centralAuthentication`, `roleBasedAccess` | Biri `false` — `finding`; ikkalasi `true` — `pass`; bittasi noma’lum — `observed` |

Fayldagi baho `assessment` maydonida; import natijasining o‘zi har doim `observed` yoki `not_checked` bo‘ladi, jonli `pass` bo‘lmaydi.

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

## Sozlamalar (SET-01…22)

Barcha yozuvlar admin uchun, CSRF bilan; GET lar, boshqacha aytilmagan bo‘lsa, kirgan har bir hisobga ochiq. Xato javoblari o‘zbekcha `detail` matni bilan qaytadi.

| Endpoint | Amal | Vakolat |
|---|---|---|
| `/api/general/options` GET | Mavjud tillar (faqat `uz`), mavzular va xabar turlari | Auth |
| `/api/settings` PUT | `language` (`uz` yoki `ru`; boshqa qiymat rad etiladi; interfeysning tashkilot standarti, API xabarlari tili uchun `Accept-Language` bo‘lmaganda ishlatiladi), `theme` (`system`, `light`, `dark`), `notifications` (`auditFinished`, `highFindings`, `licenseExpiry`, `knowledgeStale`: `true` yoki `false`) va `networkInterface` (`{name, address}` yoki `null`) | Admin |
| `/api/network/interfaces` GET | Shu kompyuterning interfeyslari: nom, holat, manzillar (`selectable`: faqat IPv4, loopback emas), saqlangan tanlov va uning holati (`selectedState`). Hech narsa o‘zgartirilmaydi va yuborilmaydi | Admin, auditor |
| `/api/vault/{id}/test` POST | Saqlangan bitta hisobni bitta nishonda faqat o‘qish bilan sinash: `{target, confirmed: true}` | Admin |
| `/api/policy/versions` GET, `/api/policy/versions/{n}` GET | Siyosat versiyalari ro‘yxati (`items`, `current` va bo‘lim nomlari `sectionLabels`; manba «bo‘lim» bo‘lsa `source.sectionLabel`) va bitta versiya (to‘liq siyosat bilan). Sozlamalar sahifasida «Ko‘rish» eski versiyani o‘zgartirmasdan to‘liq ko‘rsatadi | Auth |
| `/api/policy/diff?older=&newer=` GET | Ikki versiya orasidagi farq: `from`, `to`, `changes`, `changeCount` (haqiqiy o‘zgarishlar soni) va `changesCut` (`changes` 200 tadan kesilgan bo‘lsa `true`). Oddiy qiymat uchun qator `{path, section, sectionLabel, change: "changed"\|"added"\|"removed", before, after}`. Ro‘yxat maydoni (dasturlar ro‘yxati, zonalar, port ro‘yxatlari va boshqalar) uchun `before` va `after` yo‘q: qator `{path, change: "changed", addedCount, removedCount, added: [...], removed: [...]}`; `added` va `removed` har biri ko‘pi bilan 50 ta yozuvni matn ko‘rinishida beradi, haqiqiy son `addedCount` va `removedCount`da. Ro‘yxat faqat tartibi o‘zgargan bo‘lsa, qator `before`/`after` matnini beradi. Sozlamalar sahifasidagi «Farqi» oynasi ro‘yxat o‘zgarishida olib tashlanganlarni «Oldin», qo‘shilganlarni «Keyin» ustunida bir qatorda bittadan ko‘rsatadi | Auth |
| `/api/policy/versions/{n}/restore` POST | Eski versiyani yangi versiya sifatida saqlash: `{reason}` (kamida 5 belgi) | Admin |
| `/api/policy/baselines` GET, `/{id}` GET | O‘rnatilgan baseline to‘plamlari va bittasining to‘liq tarkibi | Auth |
| `/api/policy/baselines/{id}/preview` POST, `/apply` POST | `{mode: "fill_missing" \| "replace_fields", reason?}`; ko‘rib chiqish hech narsa saqlamaydi, qo‘llash yangi siyosat versiyasini yaratadi | Preview auth; apply admin |
| `/api/policy/sections/{name}` PUT | Alohida muharrirli siyosat bo‘limi (`riskSettings`, `softwareLists`); barchasi yangi siyosat versiyasi | Admin |
| `/api/risk/settings` GET | Joriy samarali xavf sozlamalari, har maydon oralig‘i va standarti | Auth |
| `/api/policy/software-lists` GET | Dasturlar ro‘yxati, qisqa tavsif va siyosat versiyasi | Auth |
| `/api/exceptions` GET, POST, `/{id}/revoke` POST | Istisnolar: `{object: {checkId, device, port?}, reason, owner, expiresAt}`; bekor qilish `{reason}` | GET auth; POST admin; revoke admin, auditor |
| `/api/report-template` GET, PUT | Hisobot shabloni (`template`, `logoStored`) va tanlash katalogi (`sections`, `formats`, `types`, `languages`, `logo` chegaralari, `kept`: yashirilmaydigan bo‘limlar) | GET auth; PUT admin |
| `/api/report-template/logo` PUT, DELETE, GET | Logotip yuklash (`filename`, `contentBase64`), olib tashlash va saqlangan PNG | PUT, DELETE admin; GET auth |
| `/api/retention/plan` GET | Quruq ko‘rib chiqish: nima o‘chirilishi mumkin va nima to‘sadi (`auditDays`, `evidenceDays` ixtiyoriy) | Admin |
| `/api/retention/archive` POST | Tanlangan toifalar uchun o‘qiladigan arxiv fayli; sarlavhada `X-Content-SHA256` | Admin |
| `/api/retention/apply` POST | Tasdiqlangan o‘chirish (quyiga qarang) | Admin |
| `/api/retention/logs` GET | Muddatdan eski jurnal yozuvlari arxivi; jurnalning o‘zi qisqartirilmaydi | Admin |
| `/api/retention/holds` GET, POST, `/{auditId}/release` POST | Yuridik ushlab turish: `{auditId, reason}` va olish `{reason}` | GET admin, auditor; POST admin |

**Siyosat versiyalari (SET-09).** Siyosatni har saqlash (forma, JSON hujjat, baseline, tiklash) bitta o‘zgarmas yozuv qo‘shadi: `version`, `at`, `by`, `reason`, `sha256`, `changeCount`, `source` (`manual`, `baseline`, `restore`, `legacy`). Versiyalar yozilishidan oldin saqlangan siyosat `legacy` deb belgilanadi: unga muallif yoki vaqt o‘ylab topilmaydi. Tiklash tarixni qayta yozmaydi. Audit snapshotidagi `policyUsed` (`version`, `sha256`, `name`) shu audit qaysi versiya bilan baholanganini ko‘rsatadi. Siyosatda hisob ma’lumoti bo‘lmaydi: sirga o‘xshash kalit rad etiladi.

**Baseline (SET-10).** `baselines/*.json` dasturga qo‘shib yetkaziladi va Sozlamalardan tahrirlanmaydi. Ular ARKON boshlang‘ich qiymatlari: CIS yoki boshqa tashkilot sertifikati emas. `fill_missing` faqat siyosatda yo‘q maydonlarni qo‘shadi; `replace_fields` baseline maydonlari bilan almashtiradi, ro‘yxatlar esa bo‘shatilmaydi, baseline yozuvlari qo‘shiladi. Qo‘llanadigan o‘zgarish bo‘lmasa yangi versiya yaratilmaydi. Mavjud audit o‘zgarmaydi.

**Dasturlar ro‘yxati (SET-11).** `policy.softwareLists = {mode: "deny_only" | "allow_list", entries: [...]}`; yozuv: `id`, `list` (`allowed`, `prohibited`, `special`), `name`, `publisher?`, `version?`, `platform?` (`any`, `windows`, `linux`), `reason`, `owner?`, `expiresAt?`, `devices?`. `special` yozuv egasi va muddatini talab qiladi. Ro‘yxat WIN-04 (reyestr dasturlari) va LNX-04 (dpkg yoki rpm paketlari) dalilida qo‘llanadi; hal qilib bo‘lmaydigan dastur topilma ham, o‘tish ham emas, kesilgan yoki takroriy inventar baholanmaydi. Inventar yaxlit baholanadi yoki umuman baholanmaydi: bitta yaroqsiz qator (dastur nomi yo‘q, versiya yoki ishlab chiqaruvchi matn emas, Windows’da reyestr kaliti yo‘q yoki ikki marta yozilgan) butun ro‘yxatni o‘qib bo‘lmaydigan qiladi va boshqa qatorlar «jimgina» o‘tkazib yuborilmaydi; bunda nazorat o‘z holatini saqlaydi, topilma chiqmaydi va `pass` bo‘lmaydi.

**Istisnolar (SET-12).** Muddat kelajakda va 730 kundan uzoq emas; sabab 5–500 belgi; mas’ul 2–120 belgi. `object.device` IP, nom yoki `*`. Faol istisno topilmaga `exception` (`id`, `owner`, `reason`, `expiresAt`, `by`), muddati o‘tgani `exceptionExpired` qo‘yadi; bekor qilingan hech narsa qo‘ymaydi. Belgi audit o‘qilganda soat bo‘yicha hisoblanadi: snapshot, uning xeshi va topilmalar soni o‘zgarmaydi. `/api/audits/{id}/report` hisobotida har istisno holati va qoplagan topilmalari bilan sanaladi.

**Xavf sozlamalari (SET-13).** `policy.riskSettings`: `epssStaleAfterDays` (1–365), `epssBands` (`veryHigh` > `high` > `medium`; oraliqlari: `veryHigh` 0,2–0,9, `high` 0,05–0,5, `medium` 0,005–0,1; ko‘rsatilmagani standart qiymatini oladi), `defaultLikelihood` (`O‘rta` yoki `Yuqori`; «Past» rad etiladi: ma’lumot yo‘qligi xavfni pasaytirmaydi), `exposureSteps` (1 yoki 2), `mitigationSteps` (0 yoki 1), `criticalityDefaults` (qurilma turkumi → 1…4). Formula o‘zgarmaydi. Maydon yo‘q bo‘lsa standart ishlatiladi; JSON `null` esa «yo‘q» emas, noto‘g‘ri qiymat: saqlashda rad etiladi. Allaqachon saqlangan noto‘g‘ri shakldagi yoki `null` qiymat (eski versiya yoki qo‘lda tahrir) maydon bo‘yicha e’tiborsiz qoldirilib shu maydonning standarti ishlatiladi; xavf API’lari va import buzilmaydi.

**Hisob sinovi (SET-08).** `target` bitta IP manzil (nom, CIDR va oraliq rad etiladi), hisob doirasida va istisnolarda emas bo‘lishi, `confirmed` aniq `true` bo‘lishi shart; aks holda hech narsa yuborilmaydi. Hisob turi `windows`, `ssh` yoki `ad` bo‘lishi kerak. Javob: `status` (`connected`, `failed`, `not_attempted`), `method` (ulanish usuli), `accountType`, `failure` (`label`, `cause`, `advice`: o‘zbekcha), `privilege` (daraja, tushuntirish, ta’sirlangan nazoratlar), `readCounts`, `sourceAddress`, `note`. Natijada parol, kalit va boshqa sirlar yo‘q va natija saqlanmaydi: jurnalga faqat kim, qaysi hisob, qaysi nishon va natija yoziladi. Audit yoki qayta tekshiruv ketayotganda `409` qaytadi.

**Manba interfeysi (SET-03).** `networkInterface` saqlashda va har audit boshida tekshiriladi: interfeys yo‘qolgan yoki o‘chiq bo‘lsa audit boshlanmaydi, jimgina avtomatik marshrutga qaytilmaydi. Bog‘lanadigan kanallar: TCP port va TLS, ONVIF, RESTCONF, ulanish diagnostikasi, SSH, LDAPS, SNMP. Windows WinRM/CIM ulanishini Windows PowerShell, Nuclei tekshiruvini esa alohida Nuclei dasturi (tashqi jarayon) o‘zi ochadi va IPv6 nishonlar OS marshruti bilan ulanadi: ular tanlangan manzilga bog‘lanmaydi va bu auditning `network` blokida (`notBound`) yoziladi. Operatsion tizim tarmoq sozlamalari hech qachon o‘zgartirilmaydi.

**Hisobot shabloni (SET-17).** `{organizationName, defaultLanguage: "uz", defaultType, defaultFormats: [...], sections: {assets, checks, actions, comparison, ...}}`. Faqat qo‘shimcha jadvallar o‘chiriladi: xulosa, topilmalar, istisnolar, «Qamrov va cheklovlar» va SHA-256 yozuvi shablon bilan yashirilmaydi; o‘chirilgan bo‘lim hisobotning cheklovlar ro‘yxatida nomi bilan ko‘rsatiladi. Logotip: PNG yoki JPEG, kengaytma va mazmun mos, ≤ 256 KiB, har tomoni 16–3000 piksel, jami 9 million pikseldan oshmaydi; animatsiyali, SVG, GIF va WebP rad etiladi; rasm Pillow bilan ochilib qayta kodlanadi (PNG, eng uzun tomoni ≤ 512 piksel; EXIF va ortiqcha baytlar tashlanadi) va shifrlangan omborda saqlanadi.

**Saqlash va o‘chirish (SET-19).** Muddatlar (`retention`: `auditDays`, `evidenceDays`, `logDays`, 1–3650 kun) faqat quruq ko‘rib chiqishni belgilaydi; hech narsa o‘z-o‘zidan o‘chmaydi. `plan` har toifa uchun (`audits`, `evidence`) o‘chiriladiganlar, yuridik ushlab turish yoki jarayon yozuvlari to‘sib turganlari, yangi, ishlayotgan va sanasiz saqlanadiganlar sonini va `archiveSha256` ni beradi. `apply` talabi: `{classes, confirmed: true, archiveSha256 | withoutArchive: true, confirmWorkflow?, auditDays?, evidenceDays?}`. Arxiv SHA-256 qiymati tanlovga bog‘langan: tanlov o‘zgargan bo‘lsa o‘chirish rad etiladi. Jarayon yozuvlari bor audit faqat `confirmWorkflow: true` bilan o‘chadi; yuridik ushlab turishdagi audit hech qachon o‘chmaydi. Har o‘chirilgan audit jurnalga yoziladi (ID, snapshot SHA-256, sana, toifa, jarayon yozuvlari soni). Jurnal yozuvlari zanjir yaxlitligi uchun o‘chirilmaydi: `logs` toifasi `apply` da rad etiladi, `/api/retention/logs` esa faqat arxiv fayli beradi.

**Litsenziya holati (SET-21).** `GET /api/license` javobi: `state` (`none`, `unverifiable`, `invalid`, `time_invalid`, `not_yet_valid`, `expired`, `wrong_organization`, `wrong_device`, `valid`, `expiring`), `valid`, `label`, `message` (o‘zbekcha), imzo tasdiqlangan bo‘lsa `holder`, `licenseId`, `issuedAt`, `expiresAt`, `daysLeft`, `features`, `deviceBound`, `sha256`, hamda `limits` va `behaviour`. Imzo tasdiqlanmagan (`invalid`) yoki ochiq kalit yo‘q (`unverifiable`) bo‘lsa litsenziya ichidagi hech qanday qiymat qaytmaydi. `limits` IP va audit soniga sonli chegara yo‘qligini va bitta auditning texnik chegaralarini (`maxHosts`, `concurrency`) aytadi. `POST /api/license` yaroqsiz faylni `license_<state>` kodi bilan rad etadi va `license.rejected` ni jurnalga yozadi. Tarmoqqa chiqilmaydi.

## Hisobotlar, normativ katalog va yaxlitlik (REP-01…20)

Hisobot faqat saqlangan auditdan, shu kompyuterda tuziladi; tarmoqqa hech narsa yuborilmaydi. Hisobotlar uchun hech qanday soxta son, tendensiya yoki bog‘lanish yozilmaydi: taqqoslash va tendensiya faqat saqlangan haqiqiy auditlardan olinadi.

**Turlar va formatlar.** `type`: `management` (rahbariyat), `technical`, `inventory`, `compliance`, `comparison`, `action_plan` (chora-tadbirlar rejasi; `plan` emas), `risk_register`. Rahbariyat hisobotining odatdagi tartibi: qisqa xulosa, asosiy xavflar (10 tagacha; qolgani nechta ekani yoziladi), dinamika, qamrov bo‘shliqlari, chora-tadbirlar, istisnolar va oxirida ilova sifatida to‘liq topilmalar jadvali (operator uni `exclude` bilan olib tashlay oladi; olib tashlangani «Qamrov va cheklovlar» da nomi bilan yoziladi). `format`: `json`, `html`, `csv`, `xlsx`, `docx`, `pdf`, `svg`, `png` (`svg` va `png` topologiya xaritasi; namuna va qo‘shnilar jadvali auditlari uchun rad etiladi). Majburiy bo‘limlar (audit doirasi, qamrov ko‘rsatkichlari, metodologiya, ma’lumotlar sanasi, qamrov va cheklovlar) har bir turda va har bir formatda bor va yashirilmaydi.

**`GET /api/audits/{id}/report` so‘rov parametrlari.**

| Parametr | Ma’nosi |
| --- | --- |
| `sections` | Vergul bilan: kiritiladigan mazmun bo‘limlari va tartibi (`summary`, `topRisks`, `trend`, `gaps`, `findings`, `devices`, `findingDetails`, `assets`, `topology`, `checks`, `actions`, `candidates`, `connections`, `vulnerabilities`, `exceptions`, `complianceDocs`, `requirements`, `comparison`; ro‘yxat `GET /api/report-template` → `catalogue.content`). Majburiy bo‘limlar ro‘yxatda bo‘lmasa ham qoladi. Bo‘sh ro‘yxat (`sections=`) faqat majburiy bo‘limlar degani. Bir nom ikki marta ko‘rsatilsa (`sections` ham, `exclude` ham) `400`: «takrorlangan nom bor». `topology` (Tarmoq tuzilishi) faqat `technical` turining odatdagi to‘plamida: kuzatilgan qurilmalar turi bo‘yicha guruhlanadi va qurilmalar orasidagi ulanish kuzatilmagani aytiladi. `risk_register` turi qat’iy tuzilishga ega. |
| `exclude` | Vergul bilan: odatdagi to‘plamdan olib tashlanadigan bo‘limlar. Olib tashlangan bo‘limlar hisobotning «Cheklovlar» qismida nomi bilan yoziladi. |
| `marking`, `notice` | Maxfiylik belgisi (masalan, `Maxfiy`) va izoh; hisobotning har sahifasi yoki sarlavhasida chiqadi. Berilmasa shablondagi belgi ishlatiladi; bo‘sh qiymat belgisiz degani. |
| `mask` | Vergul bilan `ip`, `hostname`, `username`: tanlanganlar taxallus bilan almashtiriladi (`IP-001`, `HOST-001`, `USER-001`). Bo‘sh qiymat shablondagi niqoblashni o‘chiradi. Boshqa qiymat `400`. Hisob parollari, kalitlar va tokenlar niqoblashdan qat’i nazar hech qachon hisobotga kirmaydi. |
| `language` | Hisobot tili: `uz` yoki `ru`. Berilmasa hisobot shablonidagi `defaultLanguage` olinadi; boshqa qiymat `400`. Rus hisobotida fayl nomiga `_ru` qo‘shiladi, JSON kalitlari o‘zgarmaydi (`language` va `textLanguages` qo‘shiladi). Katalogsiz matn o‘zbekcha qoladi va «Cheklovlar» bo‘limida sanaladi. |
| `complianceVersion` | Normativ katalogning saqlangan versiyasi bo‘yicha muvofiqlikni qayta hisoblash (audit va uning saqlangan natijasi o‘zgarmaydi). Musbat butun son; boshqa qiymat yoki mavjud bo‘lmagan versiya `400` (o‘zbekcha izoh). |
| `compareId` | `comparison` turi uchun oldingi audit; `management` turida berilmasa oldingi mos audit o‘zi tanlanadi. Taqqoslab bo‘lmaydigan juftlik sababi bilan `400`. |

Niqoblash audit maydonlari va IPv4 shakli bo‘yicha ishlaydi; erkin matn ichidagi boshqa nomlar topilmasligi mumkin va hisobot buni aytadi. Hisobotdagi SHA-256 qiymatlari niqoblanmagan auditga tegishli.

**Saqlangan nusxalar (REP-16).** Har bir yaratilgan hisobot (qo‘lda, yuklab olish orqali yoki avtomatik) o‘zgarmas versiya sifatida shifrlangan omborda saqlanadi: bir audit, tur va format uchun versiya raqami 1 dan oshib boradi, qayta yaratish yangi versiya beradi va eskisi o‘zgarmaydi. Nusxa manifesti: yaratilgan vaqt, kim va qanday (qo‘lda yoki avtomatik), algoritm, siyosat, bilimlar bazasi, normativ katalog va shablon versiyalari, auditning niqoblanmagan SHA-256 qiymatlari, maxfiylik belgisi, niqoblash tanlovi, fayl SHA-256 va hajmi hamda manifestning o‘z SHA-256 qiymati. Hisobotlar uchun joy cheklangan (bir nusxa 16 MiB, hammasi 48 MiB); joy tugasa yangi hisobot, shu jumladan `GET /api/audits/{id}/report` orqali oddiy yuklab olish ham rad etiladi va sababi yoziladi. Saqlangan nusxa o‘zgarmas: uni alohida o‘chirish yo‘li yo‘q, nusxalar faqat audit saqlash siyosati bo‘yicha o‘chirilganda ketadi. `GET /api/audits/{id}/report` har chaqirilganda yangi versiya saqlaydi (har qanday kirgan rol bilan), shu sababli bir xil hisobotni qayta-qayta yuklab olish joyni to‘ldiradi; bu ma’lum cheklov.

| Endpoint | Vazifasi | Vakolat |
| --- | --- | --- |
| `/api/audits/{id}/report-copies` GET | `items` (nusxa xulosalari: `version`, `generatedAt`, `trigger`, `file{size, sha256}`, `signature`, `approved`, `approval`), `job`, `defaults`, `storage`, `signing` | Auth |
| `/api/audits/{id}/report-copies` POST | `{type, format, options}` yangi versiya yaratadi (`options`: `sections`, `exclude`, `confidentiality`, `masking`, `complianceVersion`, `compareId`, `language`); nusxa yozuvida `language` va `untranslated` (tarjima qilinmagan matnlar soni) | Admin, auditor |
| `/api/report-copies/{cid}` GET | Bitta nusxa: manifest, tasdiqlar, eksportlar | Auth |
| `/api/report-copies/{cid}/download` GET | Saqlangan baytlar; eksport jurnalga yoziladi; sarlavhalarda `X-Content-SHA256`, `X-Report-Version`, `X-Report-Signed` | Auth |
| `/api/report-copies/{cid}/manifest` GET | Manifest JSON | Auth |
| `/api/report-copies/{cid}/package` GET | Hisobot, manifest va o‘qish yo‘riqnomasi bitta ZIPda (qabul qiluvchi ARKONsiz tekshira oladi); eksport jurnalga yoziladi | Auth |
| `/api/report-copies/{cid}/verify` GET | Saqlangan nusxani manifestga solishtiradi: `valid`, har bir tekshiruv alohida (`checks`), `signature` (`valid`, `invalid`, `not_signed`). O‘zgargan baytlar tasdiqlanmaydi | Auth |
| `/api/reports/verify` POST | Tashqaridan olingan fayl va manifest (`manifest`, `contentBase64`) yoki ARKON paketi (`packageBase64`) tekshiriladi; hech narsa saqlanmaydi | Auth (viewer ham) |

**Avtomatik hisobot (REP-01).** Audit yakunlangach (`complete`, `stopped`, `failed`; ya’ni audit oxirgi checkpointni yozganda) shablondagi `autoReport` (`enabled`, `types`, `formats`) bo‘yicha hisobotlar to‘plami fon oqimida tayyorlanadi: u auditni kechiktirmaydi va unga xato olib kelmaydi. Dastur uzilib, qayta ochilganda `interrupted` deb tiklangan auditlar uchun to‘plam o‘z-o‘zidan tayyorlanmaydi (qayta ochish hech narsani o‘zi boshlamaydi): operator uni `report-set` bilan tayyorlaydi. Natija audit hisobotlari ro‘yxatida; muvaffaqiyatsizlik yashirilmaydi: `GET /api/audits/{id}/report-job` javobi `state` (`running`, `ok`, `partial`, `failed`, `skipped`, `disabled`, `none`; `skipped` — hamma hisobot sababi bilan o‘tkazib yuborilgan yoki shablonda tur/format tanlanmagan: xato emas, sababi `note` va qatorlarda), `stateLabel`, `note`, `items[]` (`type`, `format`, `state`: `ok`, `failed`, `skipped`, `version`, `error`) beradi va xato amallar jurnaliga ham yoziladi. `POST /api/audits/{id}/report-set` (admin, auditor) to‘plamni qayta tayyorlaydi; avtomatik to‘plam hali tayyorlanayotgan bo‘lsa `409`.

**Tasdiqlash va eksport tarixi (REP-20).** `POST /api/report-copies/{cid}/approve` `{comment?}`: aniq bitta versiya shaxs nomi va faylning SHA-256 qiymati bilan tasdiqlanadi; hisobotning o‘zi o‘zgarmaydi. `POST /api/report-copies/{cid}/approval/revoke` `{reason}` (5–300 belgi) tasdiqni bekor qiladi, yozuv tarixda qoladi. `GET /api/audits/{id}/report-history`: `approvals` (kim, qachon, izoh yoki sabab, xesh) va `exports` (qachon, kim, tur, format, versiya, yo‘l: `direct` — `GET /api/audits/{id}/report` orqali yaratib yuklab olish, `download` — saqlangan nusxani yuklab olish, `package` — ZIP paket; interfeysda uzbekcha yozuv bilan; eksport paytidagi tasdiq holati, xesh). Har bir eksport xesh-zanjirli amallar jurnaliga ham yoziladi. Tasdiqlash va bekor qilish admin va auditor uchun.

**Imzo (REP-17).** `GET /api/report-signing` (`configured`, `algorithm`, `fingerprint`, `createdAt`, `createdBy`; maxfiy kalit hech qachon qaytmaydi). `POST /api/report-signing` (admin): `{"action": "generate"}` yoki `{"privateKeyPem": ...}` (Ed25519) shu kompyuterning shifrlangan omboriga kalit qo‘yadi; allaqachon kalit bo‘lsa `409`. `DELETE /api/report-signing` (admin) kalitni o‘chiradi; avval imzolangan nusxalar o‘zgarmaydi. Kalit sozlanmagan bo‘lsa manifest `not_signed` deydi; imzo soxtalashtirilmaydi. Imzo sertifikat emas: u faqat manifest shu o‘rnatilmaning kaliti bilan tuzilganini ko‘rsatadi.

**Taqqoslash va chora-tadbirlar rejasi.** `GET /api/audits/{id}/comparison?compareId=` (REP-06): `comparable`, `rows[]` (har qator `category`: `new`, `fixed`, `persisting`, `reappeared` yoki `not_observed` — «tuzatildi» deb isbotlanmagan), `counts` (topilmalar) va `candidateCounts` (CVE nomzodlari: alohida sanaladi), `differences` (doira, algoritm, siyosat, bilim bazasi farqi), `trend` (faqat ikki saqlangan auditdan); namuna, qo‘shnilar jadvali yoki turli kelib chiqishdagi (jonli, import, oflayn konfiguratsiya) auditlar sababi bilan rad etiladi (`comparable: false`, `reason`); doira, algoritm, siyosat yoki bilim bazasi farqi rad sababi emas, natija yonida yoziladi. `GET /api/audits/{id}/remediation-plan` (REP-07): `rows[]` (ustuvorlik, xavf darajasi, qurilma, mas’ul, muddat va uning manbasi — `operator` yoki siyosat (SET-14) bo‘yicha tavsiya, holat, kechikkani, bajariladigan qadamlar, ishonchlilik, `businessImpact`: saqlangan baholashdagi ta’sir darajasi va aktivning muhimligi — baho yoki muhimlik saqlanmagan bo‘lsa «Baholanmagan» / «belgilanmagan», qiymat o‘ylab topilmaydi) va `summary`; mas’ul yoki muddat kiritilmagan bo‘lsa «Tayinlanmagan» / «Belgilanmagan» deb ko‘rsatiladi; tasdiqlanmagan CVE nomzodi «tekshirish» vazifasi, tuzatish emas. Reja eksport qilinadi: `type=action_plan` (PDF, DOCX, XLSX, HTML, CSV, JSON).

**Normativ katalog (REP-05, 13, 14, 15).** `GET /api/compliance` (`documents[]`, `requirements[]`), `PUT /api/compliance` (admin; `changeReason` ixtiyoriy). Hujjat: `id`, `name`, ixtiyoriy `number`, `date`, `version`, `issuer`, `scope`. Band: `id`, `title`, ixtiyoriy `documentId`, `clause`, `checkIds` (bir band bir necha tekshiruvga, bir tekshiruv bir necha hujjat bandiga bog‘lanishi mumkin), `automation` (`auto` yoki `manual`), `manual` (`state`: `compliant` yoki `finding`, `note`; muallif va vaqtni server yozadi), `notApplicableReason`. Har saqlash yangi o‘zgarmas versiya: `GET /api/compliance/versions` va `/versions/{n}` (raqam, vaqt, muallif, sabab, SHA-256, oldingisiga nisbatan o‘zgarishlar). Audit o‘zi baholangan katalogni saqlaydi, shu sababli katalog tahrirlanganda eski hisobot o‘zgarmaydi. `GET /api/audits/{id}/compliance[?version=n]`: har band to‘rt holatdan birida: `compliant` (mos), `finding` (zid), `not_checked` (tekshirilmagan), `not_applicable` (tatbiq etilmaydi); noma’lum, kesilgan, yaroqsiz, ruxsat berilmagan yoki hech narsaga bog‘lanmagan band hech qachon «mos» emas. Takroriy dalil ham: bitta qurilmada bir xil tekshiruvning aynan bir xil yozuvi (yoki bir xil dalil SHA-256) ikki marta bo‘lsa, ular «mos» deb sanalmaydi (turli portdagi alohida dalillar takror emas). Saqlangan bog‘lanish (`checkIds`, `deviceIds`), `automation` turi yoki qo‘lda baho o‘qib bo‘lmaydigan yoki tanilmaydigan shaklda bo‘lsa band «tekshirilmagan» bo‘ladi va sababi aytiladi: bunday qiymat «hamma qurilma» yoki «avtomatik» deb taxmin qilinmaydi. `summary`da qamrov (`coveragePercent`: natijasi aniq bandlar ulushi) va muvofiqlik (`compliancePercent`: aniq natijalar ichida mos ulushi) alohida, hujjatlar kesimi (`documents[]`) va avtomatik/qo‘lda baholanganlar soni bor. `version` bilan so‘ralganda natija qayta hisoblangan ko‘rinish bo‘ladi (`recomputed: true`), hech narsa saqlanmaydi. Bu rasmiy ekspertiza yoki sertifikatlash xulosasi emas; tayyor «rasmiy» hujjatlar to‘plami ham yetkazilmaydi: hujjatlar va bandlarni tashkilot o‘zi kiritadi.

**Shablon (REP-11, 12, 17, 01).** `GET/PUT /api/report-template` ga qo‘shildi: `requisites` (`catalogue.requisites` dagi maydonlar: manzil, STIR va boshqalar), `confidentiality` (`marking`, `notice`), `masking` (`ip`, `hostname`, `username`), `autoReport` (`enabled`, `types`, `formats`), `sectionOrder`; katalogda `content` (mazmun bo‘limlari), `typeSections` (har tur uchun odatdagi to‘plam), `mandatory`, `markings`, `masking`, `requisites`. Rekvizitlar va logotip PDF, DOCX, HTML, SVG va PNG da rasm va matn bo‘lib chiqadi; XLSX, CSV va JSONda rasm yo‘q, o‘rniga tashkilot nomi, rekvizitlar va logotipning SHA-256 qiymati yoziladi.

## Exclusive mutatsiyalar

Restore, knowledge update va retention audit aktiv yoki workerlar hali tugayotgan bo‘lsa409 qaytaradi. Restore bilan bir vaqtda navbatga tushgan start eski session bilan davom eta olmaydi. Account role/password/disabled o‘zgarishi sessionlarni bekor qiladi; frontend qayta loginni ochadi.

## Xatolar

400 — invalid input;401 — login/session;403 — CSRF/origin/role/license;404 — yo‘q yozuv;409 — conflicting lifecycle;413 — transport hajmi;429 — login rate limit. Server xatosi sirli tracebackni HTTPga chiqarmaydi. Frontend xatoni yashirmasdan ko‘rsatadi; haqiqiy xizmat ulanmadi degan vaziyatda demo natija chiqarmaydi.
