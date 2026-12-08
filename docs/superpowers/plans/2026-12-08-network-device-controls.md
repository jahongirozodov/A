# 5-bosqich. Tarmoq qurilmalari, printer, IoT va NVR nazoratlari

**Maqsad** — ARKON saqlangan qurilma konfiguratsiyasi dalillarini tarix va hisobotda ko‘rsatadi. Model va versiya bo‘yicha qabul sinovlari alohida yuritiladi.

**Asos** — [yo‘l xaritasi](../../ROADMAP.md) va [talablar katalogi](../../check-catalog.json). Mavjud SNMPv3 tizim va interfeys ma’lumotlarini, ONVIF esa qurilma, vaqt, protokol va imkoniyat ma’lumotlarini o‘qiydi.

## Ish paketlari

1. **Konfiguratsiya dalili.** Mavjud `POST /api/import` yo‘lida `arkon-device-evidence-v1` formatini joriy qilish. Tarmoq boshqaruv VLAN identifikatori va ACL bog‘lanishi, printerda yakunlangan ishlarni saqlash, IoT bulut xizmati hamda NVR saqlash sozlamasidan nazorat qaydlarini chiqarish.
2. **Adapterlar va moslik.** Qo‘llab-quvvatlanadigan ishlab chiqaruvchi, model, dastur versiyasi va dalil formatlarini ro‘yxatlash. Mavjud SNMPv3 va ONVIF imkoniyatlarini shu matritsaga bog‘lash. Modellarning VLAN, ACL, LLDP/CDP, printer va NVR dalillarini tasdiqlangan eksport shakllaridan tekshirish.
3. **Qamrov va qabul.** Tarmoq segmentatsiyasi, printer siyosati, IoT konfiguratsiyasi, NVR kanal/disk/yozuv holati va haqiqiy saqlash muddati uchun alohida mezonlar va fixturelar. Kelishilgan laboratoriyada model bo‘yicha dalillarni tasdiqlash.

## Birinchi paket chegarasi

| JSON bo‘limi | Ruxsat etilgan maydonlar | Natija |
| --- | --- | --- |
| `network` | `managementVlanId` (butun 1–4094), `managementAclBound` (mantiqiy) | Dalilda ko‘rsatilgan boshqaruv VLAN va ACL bog‘lanishi |
| `printer` | `retainCompletedJobs` (mantiqiy) | Yakunlangan chop etish ishlarini saqlash sozlamasi |
| `iot` | `cloudServiceEnabled` (mantiqiy) | Bulut xizmati sozlamasi |
| `nvr` | `retentionMode` (`fixed_days`, `capacity_based`, `unknown`), `configuredRetentionDays` (musbat butun son, `fixed_days` uchun) | Saqlash rejimi va sozlangan muddat |

Taqdim etilgan yaroqli sozlama `observed` bilan qayd etiladi. Yetishmagan, noto‘g‘ri, ziddiyatli yoki takrorlangan dalil `not_checked`. Oflayn import inventarda yangi kuzatuv, jonli audit qamrovi, tarmoq ulanishi yoki muvofiqlik natijasini hosil qilmaydi.

## Amalga oshirish va tekshiruv

- [x] `device_configuration.py`da maydonlarni qat’iy baholash. Mantiqiy va sonli turlar, noma’lum qiymatlar, ziddiyatli NVR rejimi hamda xom maydonlar sinovi.
- [x] `configuration_evidence.py` va `imports.py` orqali formatni ajratish. IP doirasi, takrorlangan maydon va qurilmalar, xesh, yaroqsiz versiya hamda eksportni qayta import qilish chegarasini sinash.
- [x] Saqlash, tarix, hisobot va mavjud import oynasida manba va nazorat izohlarini ko‘rsatish. Inventar, jonli qamrov va topologiya bilan aralashmasligini tekshirish.
- [x] Windowsda umumiy `scripts/check.ps1` va alohida sinov profilida import, tafsilot hamda hisobot oqimini tekshirish. Katalogda tegishli bandlarga dalillarni bog‘lash.

## Birinchi paket sinov natijasi

- Windowsdagi `scripts/check.ps1` build, JavaScript sintaksisi, 22 ta frontend va 261 ta backend testidan o‘tdi. Talablar katalogidagi 316 kod va sarlavha asl texnik topshiriqqa mosligi tekshirildi.
- Mahalliy xizmatning alohida profilidagi Chrome sinovida 4 ta sintetik konfiguratsiya yozuvi import qilindi. Belgilangan doiradan tashqaridagi qator chiqarildi. NVR dalili va HTML hisoboti ochildi. Mavjud inventar yozuvi saqlandi, oflayn natija uchun topologiya shakllanmadi.
- NET-08, CAM-20, PRN-12 va IOT-10 bandlari qisman amalga oshirildi. Keyingi paket uchun model va versiyaga mos dalillar hamda laboratoriya qabuli kerak.
