# TZ 6.1, 20 va 21 — talab bo‘yicha holat ro‘yxati

Sana: 2026-12-10. Bu hujjat TZ v1.2 ning 6.1 (segmentatsiya va topologiya), 20 (ma’lumotlar modeli) va 21 (interfeys va nofunksional talablar) bo‘limlarini joriy kod bilan solishtiradi, shuningdek LAN-01, 03, 04, 05, 06, 07, 08 bandlari bo‘yicha ishni yozib boradi. Bu bo‘limlarning o‘z katalog kodlari yo‘q (katalog 316 kodligicha qoladi, asl DOCX bilan moslik `scripts/check_requirements.py` orqali tekshiriladi); shu sabab holat shu yerda va `docs/REQUIREMENTS_STATUS.md` hamda tegishli LAN bandlarining `acceptanceNote` maydonida yoziladi. Hech bir band `validated` emas: real qurilmalar, haqiqiy tarmoq va mustaqil ko‘rik talab qiladigan narsalar «qolgan ish» sifatida ajratilgan.

Belgilar: **Bor** — kod va avtomatik sinov bilan qoplangan; **Qisman** — bir qismi bor, qolgani yozilgan; **Yo‘q** — qurilmagan, sabab bilan; **Qasddan** — TZ so‘zlaridan ongli ravishda farq qiladi, sabab yozilgan.

## 6.1. Segmentatsiya va topologiya

Manba: `backend/arkon/topology.py` (sof funksiya, saqlangan snapshotni o‘zgartirmaydi), `GET /api/audits/{id}/topology`, `src/topology-panels.js`, `src/desktop-runtime.js` (Topologiya sahifasi), `backend/arkon/report_topology.py` (hisobot va SVG/PNG). Sinovlar: `test_topology` (42), `tests/topology-panels.test.mjs` (20), `tests/focus-keys.test.mjs` (5), `test_report_content`.

| Talab | Holat | Qayerda / izoh |
|---|---|---|
| Qamrovdagi VLAN/subnet, qurilmalar va bog‘lanishlar xaritada | Bor | Segmentlar uch xil manbadan: audit kompyuteri adapter subneti (`tasdiqlangan`), tashkilot siyosatidagi zona CIDR (`siyosat`), va faqat boshqa narsa topilmasa taxminiy /24 prefiks (`taxminiy`, VLAN deb atalmaydi). VLAN nomlari kommutatorda ro‘yxat sifatida ko‘rinadi; hech bir xost VLANga joylanmaydi (`test_vlan_names_are_listed_on_the_switch_but_no_host_is_placed_in_a_vlan`). |
| Portlar | Qisman | LLDP/CDP qo‘shni qatoridagi ikki tomonlama port nomi saqlanadi va jadvalda ko‘rinadi; kommutatorning har bir portidagi MAC jadvali (FDB) o‘qilmaydi. |
| Yo‘nalishlar (routing) | Qisman | Faqat audit kompyuterining standart shlyuzi mantiqiy bog‘lanish bo‘ladi (marshrut mavjud bo‘lgandagina). To‘liq marshrut jadvali (Windows ham) o‘qilmaydi: LAN-01 ochiq qismi. |
| Manba va manzil bo‘yicha siyosat ruxsatlari kuzatuvlar bilan solishtiriladi; katakda xizmat, manba segment, vaqt, dalil, natija | Bor | `_matrix`: har katak `service`, `sourceSegment`, `observedAt`, `evidence` (SHA-256 bilan), `state`, `reason`. |
| Holat «zid» | Bor | Taqiqlangan portda ochiq javob, shu javobni bergan dalil bilan (`test_an_open_forbidden_port_is_a_violation_with_the_evidence_and_the_source_zone`). |
| Holat «tekshirilmagan» | Bor | Javob bermagan port yopiq deb hisoblanmaydi; manba nuqtasi noma’lum bo‘lsa yo‘nalish o‘lchanmagan. |
| Holat «qamrovdan tashqari» | Bor | Maqsad zona manzillari audit qamroviga kirmasa. |
| Holat «mos» | Qasddan | Hech qachon berilmaydi. Bitta nuqtadan ochiq port kuzatilmaganligi mosligini isbotlamaydi; katak «Ochiq kuzatilmadi» deb nomlanadi, jadval ostida sabab yozilgan (`test_a_clean_answer_is_never_called_compliant_and_the_matrix_says_why`). |
| «Bloklangan ulanish faqat tasdiqlangan dalil bilan» | Qasddan | Bunday dalil manbasi (firewall jurnali yoki vendor konfiguratsiyasi) yo‘qligi uchun «bloklangan» holati berilmaydi; javobda `blocked.available=false` va sabab bor. |
| Firewall/router konfiguratsiyasi, switch SNMP/LLDP, jurnallar, import ma’lumotlari qo‘llanadi | Qisman | SNMP LLDP/CDP/VLAN jadvallari va RESTCONF ACL dalili (NET-bandlari) bor; import faylidagi `links` ro‘yxati endi «taxminiy» bog‘lanish bo‘ladi (LAN-08). Jurnallar (firewall/switch syslog) tahlil qilinmaydi; vendor konfiguratsiya fayllari tahlilchisi yo‘q. |
| Tasdiqlangan fizik / mantiqiy / taxminiy / noma’lum bog‘lanishlar alohida; manba dalili saqlanadi | Bor | `physical` faqat tarmoqdan olingan, ikki tomon bir-birini e’lon qilgan va nom bir qiymatli moslashgan LLDP/CDP uchun; `logical` shlyuz/NVR kanali; `estimated` bir tomonlama e’lon va import da’volari (importdan hech qachon `physical` chiqmaydi); `unknown` — qo‘shni nomi auditdagi qurilmaga aniq mos kelmadi: ro‘yxatda, xaritada chizilmaydi va skan qilinmaydi. Har bog‘lanish dalil havolasi (checkId, SHA-256, vaqt) bilan. |
| Segment bo‘yicha filtr | Bor | Topologiya sahifasidagi segment tanlagich. |
| Qidirish, zoom | Bor | Mavjud qidiruv va kattalashtirish; tanlangan qurilma qo‘shnilari ajratiladi. |
| SVG/PNG eksport | Bor | `report_topology.py`: faqat dalili bor bog‘lanishlar chiziladi, ular jadvalda ham sanalgan; PNG haqiqiy PNG (`test_the_drawing_shows_evidenced_links_and_lists_them_and_the_png_is_a_png`). |
| Dalil yo‘q joyda «ulanmagan» deyilmaydi | Bor | Sahifa va hisobotda: «ma’lum emas». |

**Yo‘q va yopilmagan:** real kommutator/router bilan LLDP/CDP/SNMP sinovi (laboratoriya jihozi kerak); firewall jurnallari va vendor konfiguratsiyalari tahlili; kommutator MAC (FDB) jadvali; to‘liq marshrut jadvali.

## 20. Ma’lumotlar modeli

Konseptual model: ichki yagona identifikatorlar, referensial yaxlitlik, versiyalangan snapshotlar, migratsiya va tranzaksiyalar. Saqlash: shifrlangan SQLite (`records` jadvali, `collection/id/payload`), `SCHEMA_VERSION` 1, `backend/arkon/migrations.py` (migratsiyadan oldin zaxira nusxa). Quyida TZ obyektlari joriy saqlash bilan solishtirilgan.

| TZ obyekti | Joriy saqlash | Holat |
|---|---|---|
| organizations, users, roles | `settings`, `users` (Argon2id, rol: admin/auditor/viewer), sessiyalar | Bor (bitta tashkilot, mahalliy hisoblar) |
| audit_runs, audit_scopes | `runs`: o‘zgarmas snapshot (qamrov, istisnolar, vakolat muddati, operator, vaqtlar, siyosat/baza versiyasi) | Bor |
| authorizations, exclusions | `runs[].configuration` (ruxsat muddati, istisnolar), audit jurnali | Bor |
| assets, asset_interfaces, asset_addresses | Inventar `Store.get_inventory()` saqlangan auditlardan o‘qishda hosil qilinadi; ID = IP+MAC xeshi (`inventory_id`); operator yozuvi `assetprofile` (mas’ul, joy; LAN-06). Interfeys ro‘yxati faqat SNMP o‘qilgan qurilmalarda | Qisman |
| Barqaror aktiv ID; «IP barqaror ID emas» (20.1) | IP yoki MAC o‘zgarsa yangi aktiv bo‘ladi; ikki yozuv avtomatik birlashtirilmaydi, bir MAC boshqa manzilda ko‘rilsa «IP o‘zgargan bo‘lishi mumkin» nomzodi chiqadi (LAN-07). AD obyekt identifikatori, ishonchli seriya raqami va hostname asosida baholash **yo‘q** | Qisman (noaniq moslikni birlashtirmaslik bor; ko‘p dalilli identifikatsiya yo‘q) |
| asset_observations | `runs[].devices[]` (manba, vaqt, dalillar bilan), har audit alohida | Bor |
| services, software_inventory | `devices[].services` (port/protokol/mahsulot/versiya/TLS sertifikat); dasturlar ro‘yxati `WIN-SOFTWARE` (Windows reyestri) va `LIN-PACKAGES` (Linux paket menejeri) dalilidan `GET /api/audits/{id}/devices/{device_id}/software` ko‘rinishi bilan o‘qiladi (`software_inventory.py`, qurilma oynasida «Dasturlar» yorlig‘i) | Bor (UDP xizmatlari yo‘q; reyestrga yozilmagan va paket menejeridan tashqari dasturlar ro‘yxatda yo‘q, ko‘rinish buni aytadi; bo‘sh yoki kesilgan ro‘yxat «dasturlar yo‘q» emas, «o‘qilmadi» / «to‘liq emas»; sinovlar `backend/tests/test_software_inventory.py` (30), `tests/inventory-panels.test.mjs`) |
| network_segments, network_links | Alohida saqlanmaydi: `GET /api/audits/{id}/topology` saqlangan snapshotdan hosil qiladi; importdagi bog‘lanishlar `runs[].links` da | Bor (hosila ko‘rinish; alohida jadval kerak emas, chunki dalilning o‘zi snapshotda) |
| ad_objects, ad_relationships | AD kollektorining cheklangan, hisoblangan natijalari `devices[].inventory.activeDirectory` va AD-bandlar | Qisman (to‘liq katalog nusxasi saqlanmaydi, bu ataylab: kerak bo‘lmagan shaxsiy ma’lumot yig‘ilmaydi) |
| check_definitions, check_results | `docs/check-catalog.json` (316 kod) + kod; natijalar `devices[].checks[]` | Bor |
| vulnerabilities | `runs[].vulnerabilities` (CVE nomzodlari, CVSS/KEV/EPSS alohida) | Bor |
| findings, evidence, finding_history | `runs[].findings` (o‘zgarmas) + `workflow` (holat, mas’ul, tarix) | Bor |
| risk_assessments, remediation_tasks | `riskasset`, `mitigation`, `reassessment`, topilma ish jarayoni (mas’ul, muddat) | Bor |
| security_policies | `settings`, `policyversion` | Bor |
| compliance_requirements, compliance_mappings | `normversion`, muvofiqlik xaritasi | Bor |
| credential_references | Shifrlangan `vault`; snapshot va eksportda sir yo‘q (`redaction.py`) | Bor |
| reports | `reportcopy`, `reportblob`, `reportapproval`, `reportexport` | Bor |
| update_history, audit_logs, licenses | Hash zanjirli jurnal (`events`), yangilanish yozuvlari, litsenziya | Bor |

**Migratsiya.** Bu ishda mavjud yozuvlarga yangi majburiy maydon qo‘shilmadi: tasnif (`classification`), topologiya, inventar o‘zgarishlari va mas’ul/joy ko‘rinishlari hosilaviy yoki yangi, ixtiyoriy `assetprofile` to‘plami. Eski zaxira nusxalarida u yo‘q bo‘lsa inventar bo‘sh profil bilan ishlaydi (`test_asset_profiles`); yangi to‘plam `COLLECTIONS` ga kiritildi, shu sabab portable zaxira va tiklash uni ham saqlaydi (`test_the_profile_survives_a_backup_and_restore_of_the_store`). Shu sabab `migrations.STEPS` bo‘sh qoldi va `SCHEMA_VERSION` o‘zgarmadi; sxemani o‘zgartiradigan keyingi ish zaxira nusxali qadam qo‘shishi kerak.

**Snapshot o‘zgarmasligi va sirlar.** Yakuniy snapshot o‘zgarmaydi: topologiya, tasnif va o‘zgarishlar ko‘rinishi uni o‘qiydi, yozmaydi (`test_the_stored_snapshot_is_never_changed`, `test_the_stored_audit_gives_its_links_and_the_snapshot_stays_byte_identical`, `test_a_stored_audit_snapshot_is_not_changed_by_the_card`). Topologiya javobida hisob ma’lumoti yo‘q (`test_the_response_carries_no_credentials`).

**Yo‘q:** ko‘p dalilli aktiv identifikatsiyasi (AD GUID, seriya raqami, hostname) va topilma kaliti sifatida «barqaror aktiv ID + check/CVE + xizmat nusxasi»; ular real AD/qurilma dalillari va identifikatsiya siyosati qarorini talab qiladi.

## 21. Interfeys va nofunksional talablar

21.1 ekranlari (`src/desktop-runtime.js`; navigatsiya: Bosh sahifa, Auditlar, Topilmalar, Muvofiqlik, Yo‘nalishlar, Qurilmalar, Topologiya, Hisobotlar, Sozlamalar):

| Ekran | Holat | Izoh |
|---|---|---|
| Login / Audit markazi | Bor | Mahalliy login, qamrov, preflight, jonli natija, to‘xtatish. |
| Auditlar tarixi | Bor | Sessiyalar, cheklovlar, tafsilot, taqqoslash. |
| Qurilmalar / Tarmoq xaritasi | Bor | Inventar (qidiruv, filtr, tartiblash, ustunlar, 100 qatorli «yana ko‘rsatish»), inventar kartasi (LAN-06), topologiya, xizmatlar, dasturlar ro‘yxati (qidiruv, 100 qatorli «yana ko‘rsatish», manba holati), inventar o‘zgarishlari (LAN-07). |
| Audit yo‘nalishlari (AD, Windows/Linux, antivirus/EDR, kamera/NVR, segmentlar, printer/IoT, veb) | Bor | «Yo‘nalishlar» sahifasi (`directions.py`, `GET /api/audits/{id}/directions`, `src/direction-panels.js`): har yo‘nalish uchun qurilmalar, natijalar soni, qamrov va muvofiqlik **alohida**, bajarilgan nazorat kodlari, to‘liq tekshirilmaganlik sabablari va «Kerak:» sharti. Natijasi yo‘q yo‘nalish «mos» emas, «Natija yo‘q»; import qilingan auditda hammasi «tekshirilmagan». Yo‘nalishdan Muvofiqlik sahifasi shu yo‘nalish filtri bilan ochiladi. Yo‘nalish chegarasi mahsulot qarori (katalog kodining old qo‘shimchasi), TZ buni raqamlab bermagan. Sinovlar: `backend/tests/test_directions.py` (21), `tests/direction-panels.test.mjs` (15). |
| Topilmalar / Xavflar | Bor | Filtr, dalil, risk, mas’ul, holat, qayta tekshiruv. |
| Hisobotlar / Muvofiqlik | Bor | Konstruktor, ko‘rish, tasdiqlash, eksport. |
| Bilimlar bazasi / Sozlamalar | Bor | Qoidalar, CVE paketlari, yangilanish, siyosat, hisoblar, RBAC, jurnal, litsenziya. |

Umumiy interfeys talablari:

| Talab | Holat | Dalil |
|---|---|---|
| Ishlaydigan tugmalar haqiqiy dvigatelga ulanadi; demo ma’lumot real natija sifatida ko‘rsatilmaydi | Bor | Interfeys `demo` manbali natijani rad etadi; bo‘sh holatlar halol («Dalili bor bog‘lanish yo‘q (ma’lum emas)», «Taqqoslash uchun kamida ikkita jonli audit kerak»). Hech qaerda tayyor statistika, ball yoki bog‘lanish to‘qilmaydi. |
| Qorong‘i/yorug‘ mavzu | Bor | `ux.js` va `v3.js` har ikki mavzuda toza (skriptlar ochgan holatlarda): axe 0, 12 px dan kichik matn yo‘q, 24×24 dan kichik tugma yo‘q, fokus halqasi yetishmasligi 0. Skriptlar ochmaydigan holatlar ham yopildi: `.mono` matn hamisha kamida 12 px (`max(.93em,12px)`), shu sabab xaritada tanlangan qurilma kartasidagi MAC va portlar ham (avval 11.6 px edi). |
| uz/ru | Bor | Yangi matnlar uchun ru yozuvlari `src/i18n-ru.js` va `backend/arkon/i18n_ru_extra.py` da; brauzerda `ARKONI18N.missing()` yangi sahifalarda bo‘sh; fallback ro‘yxati 11 matn. |
| Izchil jadvallar, filtrlar, qidiruv | Bor | Tartiblanadigan sarlavhalar, tur chiplari (aria-pressed), segment tanlagich; uzun jadvallar (inventar va dasturlar 100 tadan, bog‘lanishlar va o‘zgarishlar 50 tadan) bosqichma-bosqich ko‘rsatiladi va nechtadan nechtasi ko‘rsatilgani aytiladi. Muvofiqlik sahifasida yo‘nalish filtri yoqilganda «Natija bo‘yicha» sonlari shu yo‘nalish bilan cheklanadi (jadvalga mos), yuqoridagi to‘rtta son esa butun audit ekani yoziladi (`resultCounts`, `direction-panels.test.mjs`). |
| 1366×768 va 1280 da foydalanish | Bor | Topologiya, qurilmalar va kartalar 1280×800, 1366×768, 1920×1080 da gorizontal siljishsiz (`v3.js`, qo‘shimcha skriptlar). |
| Klaviatura va qulaylik | Bor | Barcha yangi boshqaruvlar tugma/yorliqli maydon; fokus halqasi tekshirildi; sertifikat va tasnif matnlari matn sifatida escape qilinadi (node sinovlari). Xizmat tabidagi HTTP/HTTPS havolasi (`.service-link`) 24 px balandlikka keltirildi (avval 16 px edi). Filtr chiplari (topologiya bog‘lanish turlari, o‘zgarish turlari) va Segment tanlagichi bosilgandan keyin ro‘yxat qayta chizilsa ham fokus bosilgan boshqaruvda qoladi: har birining o‘z `data-focus-key` kaliti bor (`tests/focus-keys.test.mjs` haqiqiy `focusKey()` va panel matni bilan sinaydi; brauzerda Enter/Space/ArrowDown bilan qo‘lda tekshirilgan). Rus tilida tanlangan qurilma kartasidagi «Bog‘lanishlar» qatori to‘liq kenglikda: «Подтверждённая физическая» kabi uzun belgi kesilmaydi (1280×800, 1366×768, 1920×1080, ikki mavzu). |

21.2 nofunksional maqsadlar (10 soniyada start, 500 ms UI, 250 qurilma/30 daqiqa, 24 soat barqarorlik va boshqalar): **tasdiqlanmagan** — TZ o‘zi «maqsadlar real o‘lchov emas» deydi va ularga yuklama laboratoriyasi hamda belgilangan xost kerak. Bu ishda o‘lchov o‘tkazilmadi va natija to‘qilmadi.

## LAN bandlari bo‘yicha qisqa holat

| Band | Holat | Qolgan |
|---|---|---|
| LAN-01 | `partial` (o‘zgarmadi) | Windows marshrut jadvali va DNS server tekshiruvi. |
| LAN-03 | `partial` (o‘zgarmadi) | Ishlab chiqaruvchi nomi (OUI bazasi): ichiga kiritilgan jadval yo‘q va uni internetdan olish taqiqlangan; keng UDP aniqlash real tarmoqsiz sinab bo‘lmaydi. |
| LAN-04 | `partial` (o‘zgarmadi) | HTTP/HTTPS havola mavjud (`safeServiceUrl`); UDP xizmatlari va firmware aniqlash yo‘q. |
| LAN-05 | `implemented` | 14 rolning har biri saqlangan dalildan hosil bo‘lishi `EveryRoleTests` da sinalgan (`test_device_classification`, 44 sinov); NVR, AP, NAS, virtualizatsiya va router/switch matni uchun ijobiy, salbiy va noma’lum kirish sinovlari bor. Qolgan: tasniflash sifati o‘lchanmagan (QA-07); hisobsiz oddiy auditda ko‘p qurilma «noma’lum» qoladi; firewall, AP, NAS va sysDescr dan olingan rollar faqat qurilma o‘zi yozgan matndan «taxminiy». |
| LAN-06 | `partial` | Interfeyslar faqat SNMP orqali o‘qilgan qurilmalarda; segment — topologiyadagi ishonch darajasi bilan. Dasturlar ro‘yxati qurilma oynasida («Dasturlar» yorlig‘i) bor; ko‘p dalilli aktiv identifikatsiyasi yo‘q. |
| LAN-07 | `implemented` | O‘rnatilgan dasturlar ro‘yxati va UDP o‘zgarishlari taqqoslanmaydi. |
| LAN-08 | `partial` | Firewall/switch/NVR vendor eksport formatlari: namunasiz tasdiqlab bo‘lmaydi; umumiy CSV/JSON ustunlari orqali kiradi. |

Batafsil: `docs/check-catalog.json` (`acceptanceNote`) va `docs/REQUIREMENTS_STATUS.md`.
