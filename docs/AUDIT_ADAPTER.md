> Bu hujjat v1.4 fixture adapterining regressiya shartnomasidir. 2.0 haqiqiy lokal API uchun `LOCAL_API.md` va `ARCHITECTURE.md`ni o‘qing.

# Audit adapteri shartnomasi — 1.0

## Maqsad

`src/audit-adapter.js` interfeysdan mustaqil, deterministik **fixture adapter**. U qurilmalarni ketma-ket aniqlash, tekshiruv holati, topilmalar va qamrov cheklovlarini namoyish qiladi. Tarmoqqa chiqmaydi, OS buyruqlarini bajarmaydi, hisob ma’lumotlarini olmaydi va ichki taymer yaratmaydi.

Bu shartnoma kelajakdagi haqiqiy adapter uchun tayanch. Haqiqiy adapter o‘z manbasini, vaqtini va dalilini to‘g‘ri belgilashi kerak; fixture natijalariga `demo: false` yozish haqiqiy auditga aylantirmaydi.

## Global API

```js
ARKONAudit.schemaVersion; // '1.0'
ARKONAudit.durationMs;    // 24000

var validation = ARKONAudit.validateScope('192.168.0.0/24');
if (!validation.valid) {
  // validation.error — foydalanuvchiga chiqariladigan o‘zbekcha xabar.
}

var run = ARKONAudit.createDemoRun({
  scope: '192.168.0.0/24',
  id: 'AUD-DEMO-123',
  startedAt: '2026-12-08T09:20:00Z',
  domainAdmin: false
});

var snapshot = run.snapshot(12000);
var exportSnapshot = run.exportSnapshot(12000);
```

`createDemoRun` noto‘g‘ri doira, identifikator yoki boshlanish sanasida `TypeError` chiqaradi. Forma adapter validatsiyasidan foydalanishi yoki xatoni ushlashi kerak. `id` — 1–100 ta lotin harfi, raqam, `_`, `.`, `:`, `-` belgilaridan iborat. `startedAt` ISO sana sifatida qaytariladi.

`elapsedMs` — **faol vaqt**. Manfiy yoki son bo‘lmagan qiymat nolga, 24 000 dan kattasi 24 000 ga keltiriladi. Har bir chaqiruv yangi oddiy obyektlar beradi. Oldingi natijani o‘zgartirish keyingi natija yoki adapter ichki ma’lumotiga ta’sir qilmaydi.

## Doira

Qo‘llab-quvvatlanadigan shakllar:

- Bitta IPv4: `192.168.0.10`.
- CIDR: `192.168.0.0/24`.
- IPv4 oralig‘i: `192.168.0.1 - 192.168.0.254`.

IPv6 va DNS nomlari ushbu adapterda yo‘q. Noto‘g‘ri oktetlar, o‘sish tartibida bo‘lmagan oraliqlar, 0–32 dan tashqari prefikslar va noaniq boshlang‘ich nollar rad etiladi. CIDR uchun host qismi berilgan bo‘lsa ham uning tarmog‘i hisoblanadi. `/31` ning ikkala manzili va `/32` ning yagona manzili olinadi; kengroq CIDR da tarmoq va broadcast manzillari chiqariladi. Aniq IP oralig‘i esa ikki chegarani ham o‘z ichiga oladi.

Namuna tanlangan doiraning birinchi mos manzillaridan ko‘pi bilan sakkiztasini oladi. `scopeHostCount` — doiradagi mumkin bo‘lgan host soni; `coverage.planned` — aynan shu namoyishdagi yozuvlar soni. Ularni haqiqiy aniqlangan qurilmalar soni bilan tenglashtirmang.

## Snapshot

| Maydon | Mazmuni |
|---|---|
| `schemaVersion` | Shartnoma versiyasi, `1.0` |
| `auditId`, `scope`, `startedAt` | Audit identifikatori, normalizatsiyalangan doira, boshlanish vaqti |
| `source`, `demo`, `networkRequests` | `fixture`, `true`, `false` |
| `scopeHostCount`, `fixtureNote` | Doiraning hajmi va namuna cheklovi izohi |
| `elapsedMs`, `durationMs`, `progress` | Faol vaqt, 24 000 ms, butun foiz |
| `phase` | `{ key, label, index }` |
| `devices` | Shu vaqtgacha ochilgan qurilma yozuvlari |
| `findings` | Shu vaqtgacha aniqlangan namunaviy topilmalar |
| `events` | Vaqt bo‘yicha saralangan voqealar |
| `coverage` | `planned`, `discovered`, `checked`, `limited`, `unreachable`, `pending` |
| `modules` | Modullarning nomi, holati va zarur izohi |
| `domainAdminRequested` | Faqat tushuntirish sozlamasi; imtiyoz bermaydi |
| `complete`, `partial` | 24 soniyaga yetgan yoki hali qisman natija |

Qurilma maydonlari: `id`, `name`, `ip`, `mac`, `vendor`, `type`, `category`, `discoveredAtMs`, `status`, `coverageReason`, `services`, `findings`, `source`, `demo`.

Xizmat yozuvi: `{ name, port, demo, url? }`. URL mavjud bo‘lsa, u tekshirilgan IPv4 dan `http://` yoki `https://` shaklida yaratiladi. Havola mavjudligi xizmat haqiqatan ishlayotganini bildirmaydi; adapter uni ochmaydi. UI qo‘lda ochiladigan havolani xavfsiz atributlar bilan chiqarishi kerak.

Topilma maydonlari: `id`, `deviceId`, `device`, `ip`, `title`, `severity`, `evidence`, `remediation`, `detectedAtMs`, `source`, `demo`. `remediation` — tavsiyalar massivi. Barcha fixture dalillari «Namuna:» deb boshlanadi.

Voqea yozuvi: `{ id, atMs, type, message, deviceId? }`. Identifikatorlar bitta audit ichida barqaror va takrorlanmaydi. `atMs` faol vaqtga tegishli; kelajak voqealari oldindan ko‘rsatilmaydi.

## Bosqich va holatlar

| Faol vaqt | `phase.key` | Mazmuni |
|---|---|---|
| 0–1 799 ms | `preflight` | Tayyorlik |
| 1 800–7 799 ms | `discovery` | Qurilmalar ketma-ket ochiladi |
| 7 800–21 499 ms | `checking` | Namunaviy tekshiruvlar va topilmalar |
| 21 500–23 999 ms | `reporting` | Natijalar jamlanadi |
| 24 000 ms | `complete` | Namoyish tugagan |

Qurilma holatlari:

| Holat | Talqin |
|---|---|
| `waiting` | Aniqlash yozuvi bor, tekshiruv navbatda |
| `checking` | Namunaviy tekshiruv ketmoqda |
| `checked` | Fixture tekshiruvlari tugagan; haqiqiy audit dalili emas |
| `limited` | Ruxsat cheklovi; tekshirilgan deb hisoblanmaydi |
| `unreachable` | Namuna urinishida javob olinmagan; o‘chirilgan deb xulosa qilinmaydi |

Modul identifikatorlari: `preflight`, `discovery`, `device-checks`, `advanced-ad`, `report`. Modul holatlari: `waiting`, `running`, `complete`, `limited`. Kengaytirilgan AD moduli tekshiruv bosqichidan boshlab `limited`: haqiqiy hisob va haqiqiy AD tekshiruvi mavjud emas. Bu faqat namoyish adapteriga tegishli; haqiqiy auditda AD katalogi nazoratlari (AD-001…044) hisob va scope ichidagi domen kontrollerida ishlaydi: [LOCAL_API.md](LOCAL_API.md#active-directory-katalogi-ad-001ad-044).

Sakkiz hostli to‘liq namoyishda 6 ta qurilma `checked`, 1 ta `limited`, 1 ta `unreachable`; to‘rtta namuna topilma bo‘ladi. Cheklangan va javobsiz qurilmalarga topilma yo‘qligi asosida «xavfsiz» bahosi berilmaydi. Hisob invarianti:

```text
checked + limited + unreachable + pending = planned
```

## Ilovaning mas’uliyati

Adapter faqat berilgan faol vaqtdagi natijani hisoblaydi. Ilova taymer, pauza, davom ettirish, to‘xtatish va uzilish holatini boshqaradi. To‘xtatilgan yoki uzilgan natijaning sababini ilova qo‘shimcha metama’lumotda saqlaydi; `snapshot(24000)` chaqirib, uni sun’iy yakunlangan natijaga aylantirmaydi.

Tarix uchun ilova ko‘pi bilan 20 ta auditning doirasi, identifikatori, vaqti, faol davomiyligi, yakuniy holati va kerakli demo sozlamalarini saqlaydi. Qayta ochilganda fixture aynan shu ma’lumotdan qayta yaratiladi. Tugallanmagan yozuv uzilgan holatda tiklanadi; avtomatik ishlash boshlanmaydi.

Haqiqiy adapter qo‘shilganda bu qayta yaratish usuli real dalillarning o‘rnini bosa olmaydi. Haqiqiy dalillarni saqlash, shifrlash, yaxlitlik, ruxsat va audit izi alohida ishlab chiqilishi kerak.

## Sinovlar

`tests/audit-adapter.test.mjs` doira chegaralari, deterministik bosqichlar, qamrov hisoblari, cheklovlar, Domain Admin belgisi, obyekt izolyatsiyasi va tarmoq/taymer chaqirilmasligini tekshiradi. Testlar Node o‘rnatilgan kutubxonalaridan foydalanadi. Integratsiya hamda vizual tekshiruvlarning haqiqiy yakuni `docs/VALIDATION.md` da beriladi.
