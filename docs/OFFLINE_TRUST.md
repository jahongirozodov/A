# Oflayn bilimlar va litsenziya

## Rollar

Audit kompyuterida faqat tekshiruvchi ochiq kalit bo‘ladi. Paket/litsenziya imzolash maxfiy kaliti alohida ishonchli issuer muhitida qoladi. ARKON avtomatik test kaliti yaratmaydi va demo litsenziyani faol deb ko‘rsatmaydi.

`python tools/offline_admin.py --help` va har bir subcommand `--help` aniq argumentlarni ko‘rsatadi. `keygen` private/public output pathni aniq talab qiladi, mavjud faylni bosmaydi, default private PEMni parol bilan shifrlaydi. `--unencrypted` faqat issuerning aniq qarori bilan ishlatiladi.

## Oflayn CVE paketi

`.arkupd` arxivida UTF-8 `manifest.json`, manifestning 64 baytli Ed25519 imzosi `manifest.sig` va `advisories.json` bo‘ladi. Manifestda paket sxemasi, ma’lumot sxemasi, ketma-ket o‘sadigan `sequence`, `createdAt`, mos ilova versiyalari hamda `advisories.json` faylining SHA-256 xeshi imzolangan holda saqlanadi.

Emitent yozuvlarni qo‘lda tayyorlashi yoki rasmiy manbalardan `collect-cve` orqali yig‘ishi mumkin. `build-update` mahalliy JSON faylini oflayn imzolaydi.

- `1.0` standart tanlov. Mavjud `id`, `product` va aniq `versions` ro‘yxati ishlaydi.
- `1.1` yozuvida `CVE-` bilan boshlangan identifikator, `product` va `evidenceKind` talab etiladi. CVE identifikatorida to‘rt xonali yildan keyin 4–19 ta ASCII raqam keladi. Dalil turi `linux-package`, `operating-system`, `web-banner`, `camera-firmware`, `printer-firmware`, `iot-firmware` yoki `windows-software` bo‘ladi. `web-banner` veb-server javob sarlavhasida e’lon qilgan mahsulot va nuqta bilan ajratilgan raqamli versiyadir; u soxtalashtirilgan yoki yashirilgan bo‘lishi mumkin, shuning uchun moslik doim nomzod bo‘lib qoladi (WEB-08). `camera-firmware` kamera yoki NVR ONVIF `GetDeviceInformation` orqali o‘zi e’lon qilgan ishlab chiqaruvchi, model va firmware matnidir; `product` shu ishlab chiqaruvchi va model matnlari orasida bitta bo‘shliq bilan yoziladi (masalan `Fixture Maker CAM-1`), versiya esa uch qismli raqamli (`2.4.1`). Qurilma o‘z firmware ini noto‘g‘ri yoki yashirin e’lon qilishi mumkin, shuning uchun bu moslik ham doim nomzod bo‘lib qoladi va qo‘lda tasdiqlashni talab qiladi (CAM-05). `printer-firmware` va `iot-firmware` printer yoki UPS SNMPv3 standart MIB (ENTITY-MIB, UPS-MIB) orqali o‘zi e’lon qilgan ishlab chiqaruvchi, model va firmware/dastur versiyasi matnidir (PRN-04, IOT-03); UPS-MIB dastur versiyasi bo‘lmasa ENTITY-MIB qiymati ishlatiladi, tarmoq kartasi (agent) versiyasi hech qachon firmware sifatida olinmaydi. Bu moslik ham faqat nomzod. Kamida bitta aniq `versions` qiymati yoki bitta `affectedRanges` oralig‘i beriladi. Bir mahsulot va dalil turi uchun CVE yozuvi bitta bo‘ladi.
- `1.2` sxemasi 1.1 yozuvlari bilan birga `nvd`, `msrc`, `debian` manba yozuvlarini va `binding` inventar bog‘lanishlarini qabul qiladi.
- `1.3` sxemasi 1.2 yozuvlariga qo‘shimcha `ubuntu` va `rpm` tuzatish yozuvlarini qabul qiladi. 1.2 paketidagi bunday yozuv rad etiladi.
- `1.4` sxemasi 1.3 yozuvlariga qo‘shimcha `lifecycle` yozuvlarini, `1.5` sxemasi esa 1.4 yozuvlariga qo‘shimcha `windows-lifecycle`, `windows-updates`, `security-product` va `windows-service` yozuvlarini qabul qiladi ([Windows bilim yozuvlari](#windows-bilim-yozuvlari-15-sxema)). Bunday yozuv eski sxemali paketda rad etiladi.
- Oraliqdagi `minInclusive` qiymati kiradi, `maxExclusive` qiymati kirmaydi. Ikkala chegara ham `x.y.z` shaklida bo‘ladi. Har bo‘lak 1–6 ta ASCII raqamdan iborat. `0` qabul qilinadi, `01` kabi boshidagi nollar qabul qilinmaydi. Quyi chegara yuqori chegaradan kichik bo‘lishi kerak.
- `excludedVersions` aniq versiya satrlarini o‘z ichiga oladi. Istisno aniq versiya va oraliq mosligini bekor qiladi. Distributiv suffiksi, epoch yoki boshqa qo‘shimchasi bo‘lgan kuzatilgan versiya faqat aniq satr orqali solishtiriladi. Har bir yozuvda ko‘pi bilan 64 ta oraliq, `versions` va `excludedVersions` ro‘yxatlarining har birida 10 000 tagacha 128 belgili satr beriladi.
- Paket 32 MiB, ochilgan tarkib 64 MiB va ro‘yxat 100 000 ta yozuv bilan chegaralangan. Bitta NVD yozuvi uchun 1 MiB, qolgan yozuvlar uchun 64 KiB chegara qo‘llanadi.

Quyidagi sun’iy yozuvda `1.2.0` mos keladi, `1.2.5` istisno qilinadi, `1.3.0` esa oraliqdan tashqarida. Distributivning `1.3.4-2+fixture` versiyasi aniq ro‘yxatda keltirilgan.

```json
[
  {
    "id": "CVE-2026-99999",
    "product": "fixture-tool",
    "evidenceKind": "linux-package",
    "versions": ["1.3.4-2+fixture"],
    "affectedRanges": [{"minInclusive": "1.2.0", "maxExclusive": "1.3.0"}],
    "excludedVersions": ["1.2.5"]
  }
]
```

Nashr qilinadigan paketga yangi `sequence` va 1.1 sxemasini qo‘llaydigan ilova versiyalarini bering. Maxfiy kalit emitent kompyuterida qoladi. Quyidagi buyruqlar mahalliy fayllardan foydalanadi.

```powershell
python tools/offline_admin.py build-update --private-key C:/issuer/private.pem --advisories C:/issuer/advisories.json --sequence 7 --data-schema-version 1.1 --created-at 2026-01-01T00:00:00Z --min-app-version 2.0.1 --max-app-version 2.0.1 --output C:/issuer/knowledge.arkupd
python tools/offline_admin.py verify-update --public-key C:/issuer/public.pem --app-version 2.0.1 --input C:/issuer/knowledge.arkupd
```

Qayta yig‘ishda bir xil yozuvlar tartibi, manifest qiymatlari, imzolash kaliti va Python/zlib muhitidan foydalaning. `--created-at` berilmasa joriy vaqt qo‘llanadi. ZIP a’zolarining metama’lumoti belgilangan, shuning uchun yig‘ish vaqti arxiv baytlarini o‘zgartirmaydi. `verify-update` paketning SHA-256 xeshini va imzo holatini qaytaradi. O‘rnatilgan paketdan yangi ekanini audit kompyuteri import paytida tekshiradi.

Tasdiqlangan ochiq kalitni `trust/knowledge-public.pem`ga joylang va ilovani qayta ishga tushiring. **Sozlamalar → Bilim va litsenziya → Paket yuklash** orqali imzolangan paketni import qiling. Ilova nomuvofiq imzo, xesh, sxema yoki versiyani, takroriy JSON maydonlarini, ZIP ichidagi yaroqsiz yo‘l va symlinkni hamda eski yoki takroriy ketma-ketlikni rad etadi. Yangilash faol audit paytida bajarilmaydi. Audit boshida tekshirilgan paket nusxasi yakungacha qo‘llanadi.

Mahsulot, inventar turi va versiya mosligi auditor ko‘rib chiqadigan CVE nomzodini beradi. Natija qurilma oynasida va texnik hisobotda ko‘rinadi. Audit yozuvida paket SHA-256 xeshi va kuzatilgan inventar dalilining xeshi saqlanadi. Build, patch, backport va konfiguratsiya holati alohida dalil bilan tekshiriladi. Nomzod audit topilmasi, xavf balli yoki muvofiqlik natijasiga qo‘shilmaydi.

### Rasmiy manbalardan yig‘ish

Internetga ulangan emitent muhitida `collect-cve` tanlangan doiradagi yozuvlarni yangi mahalliy JSON fayliga yozadi. Nashr kaliti bilan bajariladigan `build-update` va iste’molchining `verify-update` buyruqlari shu fayl bilan oflayn ishlaydi. Yangi `sequence` bilan import qilingan paket avvalgi paketni almashtiradi. Yozuvlar qamrovi tanlangan sana, MSRC hujjati va Debian paketlariga bog‘liq.

```powershell
python tools/offline_admin.py collect-cve --nvd-cve CVE-2024-21413 --msrc-document 2024-Feb --debian-release bookworm --debian-package openssl --output C:/issuer/publishers.json
python tools/offline_admin.py build-update --data-schema-version 1.2 --advisories C:/issuer/publishers.json --private-key C:/issuer/private.pem --sequence 8 --output C:/issuer/publishers.arkupd
python tools/offline_admin.py verify-update --public-key C:/issuer/public.pem --input C:/issuer/publishers.arkupd
```

- NVD uchun `--nvd-cve` o‘rniga `--nvd-start` va `--nvd-end` orqali so‘nggi tahrir vaqtini tanlash mumkin. Ikkala sana `YYYY-MM-DD` yoki vaqt siljishi ko‘rsatilgan ISO shaklida beriladi. 120 kundan uzun oraliq qabul qilinmaydi. Sahifalar tanlangan limitga sig‘masa, buyruq xato bilan tugaydi. Ixtiyoriy API kalitiga `--nvd-key-env` orqali muhit o‘zgaruvchisi nomini bering. Bu mahsulot NVD API ma’lumotidan foydalanadi. NVD mahsulotni tasdiqlamagan va sertifikatlamagan. [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities)
- `--msrc-document` bir nechta oy uchun takrorlanishi mumkin. Bir yil hujjatlarini olish uchun `--msrc-year` ishlatiladi. Paket ta’sirlangan deb ko‘rsatilgan rasmiy mahsulot nomi va identifikatorini hamda bir ma’noli tuzatish buildini saqlaydi. [Microsoft CVRF API](https://github.com/Microsoft/MSRC-Microsoft-Security-Updates-API/blob/main/docs/swagger.yaml)
- Debian uchun relizning aniq kod nomi va bitta yoki bir nechta manba paketi kerak. Rasmiy kuzatuvchidan haqiqiy tuzatish versiyasi berilgan `resolved` yozuvlari olinadi. [Debian Security Tracker](https://security-tracker.debian.org/tracker/)

### Inventar bog‘lanishi va talqin

Emitent `--bindings` orqali inventardagi aniq mahsulot nomini CPE 2.3 nomi yoki MSRC mahsuloti bilan bog‘laydi. Bir inventar yozuviga bir nechta turli bog‘lanish mos kelsa, u noaniq hisoblanadi. Quyidagi nomlar faqat format namunasi.

```json
[
  {
    "kind": "binding",
    "evidenceKind": "linux-package",
    "product": "fixture-tool",
    "cpe": "cpe:2.3:a:fixture_vendor:fixture_tool:*:*:*:*:*:*:*:*"
  },
  {
    "kind": "binding",
    "evidenceKind": "operating-system",
    "product": "Fixture Windows",
    "msrcProduct": "Fixture Windows, x64 Edition",
    "architecture": "x64",
    "versionPrefix": "10.0.99999"
  }
]
```

CPE nomida mahsulot identifikatori aniq, versiya maydoni `*` bo‘ladi. Audit bu maydonga kuzatilgan to‘liq versiyani qo‘yadi. CPE shartlari `AND`, `OR`, inkor, zarur mahsulotlar va ochiq yoki yopiq versiya chegaralarini baholaydi. Qisman inventardagi yetishmagan dalil noma’lum deb olinadi. Oraliqlar teng bo‘lakli raqamli versiyalar uchun ishlaydi. Ichki wildcard va vendorning maxsus versiya tartibi tasdiqlanmagan shart sifatida qoladi. [NIST CPE 2.3](https://csrc.nist.gov/pubs/ir/7696/final)

MSRC bog‘lanishi Windows nomi, `x64`, `arm64` yoki `x86` arxitekturasi va aniq build prefiksi bilan chegaralanadi. Windows yig‘uvchisi `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` kalitidagi `CurrentBuildNumber` va `UBR` qiymatlarini `StdRegProv`ning faqat `GetStringValue` va `GetDWORDValue` metodlari bilan o‘qiydi. Registrydagi build raqami `Win32_OperatingSystem` versiyasi va `BuildNumber` qiymatiga teng bo‘lsa, to‘liq build `10.0.22631.3155` shaklida tuziladi. MSRC tuzatish buildining dastlabki uch bo‘lagi shu buildga teng bo‘lganda UBR solishtiriladi. Teng yoki katta UBR tuzatish chegarasi dalili sifatida ko‘rsatiladi va MSRC nomzodi yaratilmaydi. Kichik UBR `MSRC tuzatish buildidan past` nomzodini beradi. UBR o‘qilmasa, build qatori boshqa bo‘lsa yoki tuzatish buildi berilmagan bo‘lsa, MSRC mahsuloti mosligi avvalgidek tasdiqlanmagan nomzod bo‘lib qoladi. To‘liq build ma’lum bo‘lganda NVD CPE nomiga ham shu build qo‘yiladi va registry dalilining xeshi kontekstga qo‘shiladi.

Debian chegarasi `os-release` kod nomi, `dpkg` tasdiqlagan o‘rnatilgan paket va to‘liq manba versiyasiga tayanadi. Epoch, distributiv reviziyasi va `~` belgisi Debian tartibida baholanadi. `~bpo` belgisi relizga mos kelganda shu relizning alohida backports qoidasini tanlaydi. Chegaraga yetgan paket dalil sifatida ko‘rsatiladi. Mustaqil NVD nomzodi paketning kelib chiqishini auditor tekshirishi uchun saqlanadi. [Debian versiya qoidalari](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version)

### Ubuntu va RPM tuzatish yozuvlari

Emitent tekshirgan yozuvlarni `collect-cve --distribution-fixes` yoki `build-update --data-schema-version 1.3` orqali imzolaydi. Har yozuvda faqat `kind`, `id`, `package`, `release` va `fixedVersion` maydonlari bo‘ladi. Quyidagi nomlar faqat format namunasi.

```json
[
  {"kind": "ubuntu", "id": "CVE-2026-99997", "package": "fixture-src", "release": "noble", "fixedVersion": "1.2-3ubuntu0.24.04.1"},
  {"kind": "rpm", "id": "CVE-2026-99997", "package": "fixture", "release": "rhel-9", "fixedVersion": "1:1.2-4.el9_5"}
]
```

```powershell
python tools/offline_admin.py collect-cve --distribution-fixes C:/issuer/fixes.json --output C:/issuer/fixes-collected.json
python tools/offline_admin.py build-update --data-schema-version 1.3 --advisories C:/issuer/fixes-collected.json --private-key C:/issuer/private.pem --sequence 9 --output C:/issuer/fixes.arkupd
```

- Ubuntu yozuvida manba paketi va `xenial`, `bionic`, `focal`, `jammy`, `noble`, `plucky`, `questing` yoki `resolute` kod nomi bo‘ladi. Audit `os-release`dagi `ID=ubuntu` va `VERSION_CODENAME`, `dpkg` tasdiqlagan o‘rnatilgan paket va to‘liq manba versiyasiga tayanadi. Versiyalar Debian tartibida solishtiriladi. `ubuntu0.22.04.1`, `~22.04.1` yoki `~ubuntu22.04.1` kabi boshqa reliz belgisi bo‘lgan versiya solishtirilmaydi.
- RPM yozuvida manba RPM nomi va `rhel-9`, `almalinux-9`, `rocky-9`, `centos-9`, `ol-9`, `fedora-41` yoki `amzn-2023` kabi `os-release` `ID` va asosiy `VERSION_ID` juftligi bo‘ladi. Tuzatish versiyasi `[epoch:]versiya-reliz` shaklida beriladi va relizda distributivga mos `el`, `fc` yoki `amzn` tegi bo‘lishi kerak. Har bir distributiv o‘z yozuvini oladi, Red Hat chegarasi qayta yig‘ilgan distributivlarga avtomatik qo‘llanmaydi.
- RPM yig‘uvchisi `%{SOURCERPM}` qiymatini o‘qiydi. Manba RPM fayl nomida epoch bo‘lmagani uchun o‘rnatilgan binar paketning epoch qiymati qo‘llanadi. Taqqoslash rpm 4.15 va keyingi tartibiga mos: epoch, keyin versiya va reliz bo‘laklari, `~` oldin, `^` keyin keladi.
- Boshqa reliz tegi, tegsiz reliz yoki modul oqimi (`module`) belgisi bo‘lgan o‘rnatilgan versiya noma’lum bo‘lib qoladi. Modul oqimlari uchun alohida dalil kerak.
- Chegaraga yetgan paket qurilma oynasidagi «Tuzatish chegarasiga yetgan paket va buildlar» jadvalida ko‘rsatiladi. Chegaradan past paket nomzod bo‘ladi. Bir xil CVE uchun NVD nomzodi saqlanadi va unga `fixThreshold` dalili biriktiriladi.

Ubuntu CVE Tracker va Red Hat Security Data ma’lumotlarini avtomatik yig‘ish hali qo‘shilmagan. Emitent yozuvlarni rasmiy manbadan tekshirib tayyorlaydi.

### Qurilma modeli hayotiy sikli (NET-02, NET-14)

`build-update --data-schema-version 1.4` paketi 1.3 yozuvlariga qo‘shimcha `kind: "lifecycle"` yozuvlarini qabul qiladi. Har yozuv bitta modelni aniq `sysObjectId` bilan belgilaydi (prefiks yoki wildcard qabul qilinmaydi). Quyidagi nomlar faqat format namunasi.

```json
{"kind": "lifecycle", "sysObjectId": "1.3.6.1.4.1.99999.1.7", "vendor": "Fixture Net", "model": "FX-24",
 "firmwareMarker": "Firmware ", "minimumFirmware": "2.4.1", "endOfSupport": "2027-06-30", "source": "Fixture bulletin FN-2026-01"}
```

- `minimumFirmware` va `endOfSupport` dan kamida bittasi kerak; `minimumFirmware` bilan `firmwareMarker` birga beriladi. `source` ishlab chiqaruvchi xabarnomasiga havola, sana emitent tomonidan kiritiladi: ARKON hech qachon sana yoki versiyani o‘zi hisoblamaydi.
- Audit modelni faqat SNMPv3 `sysObjectID` qiymatidan, firmware ni esa shu qurilmaning `sysDescr` matnida `firmwareMarker` dan keyin kelgan yagona oddiy nuqtali raqamdan (`2.3.9`) o‘qiydi. Bo‘shliq, vergul, nuqtali vergul yoki matn oxiridan boshqa belgi bilan tugagan (`15.2(4)E`, `2.3.9a`), ikki xil versiya aytgan yoki yo‘q matn firmware ni noma’lum qoldiradi.
- Yozuv topilmasa, 1.4 paket o‘rnatilmagan bo‘lsa yoki SNMP o‘qilmasa NET-02 va NET-14 `not_checked` bo‘ladi, hech qachon `pass` emas. `pass` faqat «imzolangan bazadagi minimal versiyadan past emas» va «baza sanasiga ko‘ra muddat tugamagan» degani; zaiflik yo‘qligini bildirmaydi.

Kamera va NVR/DVR modeli uchun yozuv `sysObjectId` o‘rniga qurilma ONVIF `GetDeviceInformation` da e’lon qilgan matnni ishlatadi (CAM-04, CAM-21). Nomlar faqat format namunasi.

```json
{"kind": "lifecycle", "onvifManufacturer": "Fixture Maker", "onvifModel": "CAM-1", "vendor": "Fixture Maker", "model": "CAM-1",
 "minimumFirmware": "2.5.0", "endOfSupport": "2027-06-30", "source": "Fixture bulletin FM-2026-02"}
```

- `onvifManufacturer` va `onvifModel` birga beriladi, `sysObjectId` va `firmwareMarker` bo‘lmaydi. Model kaliti — bo‘shliqlari bir xillashtirilgan va katta-kichik harf farqi hisobga olinmaydigan aniq matn; prefiks yoki wildcard qabul qilinmaydi. Bir ONVIF modeli uchun bitta yozuv bo‘ladi.
- Firmware qurilmaning `FirmwareVersion` maydonidan o‘qiladi va faqat matnda bitta oddiy nuqtali raqam (`2.4.1`) bo‘lsa solishtiriladi. Ikki xil raqam aytgan, juda uzun yoki nuqtali raqamsiz matn firmware ni noma’lum qoldiradi (`observed`, hech qachon `pass` emas).
- `pass` «imzolangan bazadagi minimal versiyadan past emas» va «baza sanasiga ko‘ra muddat tugamagan» degani; qurilma e’lon qilgan firmware ga tayanadi va zaiflik yo‘qligini bildirmaydi. Yozuv yoki paket bo‘lmasa CAM-04 va CAM-21 `not_checked`.

### Windows bilim yozuvlari (1.5 sxema)

`build-update --data-schema-version 1.5` paketi 1.4 yozuvlariga qo‘shimcha to‘rt turdagi Windows yozuvini qabul qiladi. Yozuv sanasi, KB raqami va mahsulot nomini emitent o‘zi, rasmiy ishlab chiqaruvchi manbasidan tekshirib kiritadi: ARKON hech qachon sana, yangilanish yoki mahsulot nomini o‘zi hisoblamaydi yoki taxmin qilmaydi. Yozuvi bo‘lmagan qurilma yoki build uchun natija `not_checked` (noma’lum) bo‘ladi, hech qachon qo‘llab-quvvatlanadi, yangilangan yoki himoyalangan deb belgilanmaydi. Quyidagi nomlar va sanalar faqat format namunasi.

```json
[
  {"kind": "windows-lifecycle", "windowsBuild": "10.0.19045", "captionContains": "Pro", "product": "Fixture Windows 10 22H2",
   "endOfSupport": "2026-12-31", "source": "Fixture lifecycle bulletin"},
  {"kind": "windows-updates", "windowsBuild": "10.0.19045", "catalogueDate": "2026-12-01", "source": "Fixture update catalogue",
   "updates": [{"kb": "KB5031356", "releasedOn": "2026-10-10", "minimumRevision": 3570}, {"kb": "KB5032189", "releasedOn": "2026-11-14"}]},
  {"kind": "security-product", "role": "edr", "product": "Fixture EDR", "vendor": "Fixture",
   "serviceNames": ["FixtureEdrAgent"], "securityCenterNames": ["Fixture EDR Sensor"], "source": "Fixture product list"},
  {"kind": "windows-service", "serviceName": "FixtureLegacyService", "classification": "unnecessary", "severity": "Past",
   "rationale": "Namuna: ofis kompyuterida kerak emas.", "source": "Fixture service list"},
  {"kind": "binding", "evidenceKind": "windows-software", "product": "Fixture Reader", "cpe": "cpe:2.3:a:fixture:reader:*:*:*:*:*:*:*:*"},
  {"id": "CVE-2026-99998", "product": "Fixture Reader", "evidenceKind": "windows-software", "severity": "high", "cvss": 8.1, "versions": ["1.2.3"]}
]
```

- `windows-lifecycle` bitta Windows build qatorini (`Win32_OperatingSystem.Version`, masalan `10.0.19045`) va qo‘llab-quvvatlash tugash sanasini (`YYYY-MM-DD`) bog‘laydi. Ixtiyoriy `captionContains` bir build ichidagi nashrlarni ajratadi (OS nomida bor matn, katta-kichik harf hisobga olinmaydi). Bir build va nashr uchun bitta yozuv bo‘ladi. WIN-02: tugash sanasi o‘tgan bo‘lsa `finding`, tugamagan bo‘lsa `pass` (bu yangilanishlar o‘rnatilganini bildirmaydi).
- `windows-updates` bitta build qatori uchun emitent `catalogueDate` sanasida ro‘yxatga olgan xavfsizlik yangilanishlarini beradi (1–200 ta, `kb` takrorlanmaydi, `releasedOn` katalog sanasidan keyin bo‘lmaydi). Ixtiyoriy `minimumRevision` yangilanishni o‘z ichiga olgan eng kichik `UBR` revizyasidir: shu yo‘l bilan almashtirilgan kumulyativ yangilanish tanib olinadi. WIN-03: o‘rnatilgan hotfix ro‘yxati yoki revizyaga ko‘ra yetishmagan yangilanish `finding`; ro‘yxat yoki revizya tasdiqlamagan yangilanish `observed`, katalog sanasi 45 kundan eski yoki audit sanasidan keyin bo‘lsa `pass` berilmaydi. Katalogda yo‘q yangilanishlar baholanmaydi.
- `security-product` antivirus yoki EDR mahsulotini (`role`: `antivirus` yoki `edr`) aniq Windows xizmat nomlari (`serviceNames`) va aniq Security Center nomlari (`securityCenterNames`, 20 tagacha) bilan belgilaydi; kamida bittasi kerak, bir nom ikki mahsulotga berilmaydi. Microsoft Defender for Endpoint (`Sense` xizmati) va Microsoft Defender antivirusi yozuvsiz ham tanib olinadi. WIN-06 va WIN-09 mahsulot e’lon qilgan holatga tayanadi.
- `windows-service` bitta Windows xizmatini (`serviceName`, 128 belgigacha, katta-kichik harfga e’tiborsiz, takrorlanmaydi) `classification` (`dangerous` yoki `unnecessary`), `severity` (`Yuqori`, `O‘rta` yoki `Past`), 240 belgigacha `rationale` va `source` bilan belgilaydi. WIN-23: ro‘yxatdagi xizmat yoqilgan (ishlayotgan yoki o‘zi ishga tushadigan) bo‘lsa shu `severity` bilan topilma, ro‘yxat sababi yozuvdan olinadi; ro‘yxatdagi birorta xizmat yoqilmagan va xizmatlar ro‘yxati to‘liq bo‘lsa `pass` (ro‘yxatda yo‘q xizmatlar baholanmaydi). Ro‘yxatni emitent o‘zi tashkil qiladi: ARKON xizmatni xavfli yoki keraksiz deb o‘zi belgilamaydi; paketda `windows-service` yozuvi bo‘lmasa WIN-23 xizmatlarni baholamaydi (`observed`), tashkilotning `forbiddenServices` ro‘yxati alohida qo‘llanadi.
- `windows-software` dalil turi (`binding` va CVE yozuvida) Windows reyestridagi dastur nomi va `DisplayVersion` qiymatini CVE yozuvi bilan bog‘laydi (WIN-05). Matn o‘rnatuvchining o‘zi yozgan va soxtalashtirilgan bo‘lishi mumkin, shuning uchun moslik doim nomzod (`tentative`) bo‘lib qoladi va qo‘lda tasdiqlashni talab qiladi. Dasturlar ro‘yxati kesilgan, takrorlangan yoki yaroqsiz bo‘lsa solishtirish o‘tkazilmaydi.
- Paket o‘rnatilmagan bo‘lsa yoki 1.5 sxemali bo‘lmasa WIN-02, 03 va 05 `not_checked`, WIN-06 faqat Security Center va Defender yozuvi, WIN-09 esa faqat `Sense` xizmati bo‘yicha baholanadi, WIN-23 esa `observed` bo‘lib qoladi. Audit boshlanishda tekshirilgan paket bir marta pin qilinadi va butun audit shu paket bilan ishlaydi; natijada paket ketma-ketligi va SHA-256 qiymati saqlanadi.

### Operator fayl dalillari (WIN-20, 21, 29, 30)

`gpresult /x`, `auditpol /backup`, LAPS atributi va zaxira holati fayllari imzolangan bilim paketining qismi emas: ularni administrator qurilmada o‘zi oladi va [import](LOCAL_API.md#windows-xavfsizlik-sozlamalari-dalilini-import-qilish-win-20-21-29-30) qiladi. Shuning uchun ular imzo bilan tasdiqlangan deb ko‘rsatilmaydi: natija `provenance` (fayl nomi, qator raqami, SHA-256) bilan alohida saqlanadi va jonli audit hamda muvofiqlik foiziga qo‘shilmaydi. ARKON bu fayllarni faqat o‘qiydi: vositani ishga tushirmaydi, qurilmaga ulanmaydi. XML hujjat `DOCTYPE`, `ENTITY` va stil ko‘rsatmasi uchun tahlildan oldin rad etiladi; faqat GPO nomlari, audit kichik toifalari va qiymatlari, LAPS atributining mavjudligi va zaxira vaqti saqlanadi. Bo‘limning yuqori darajasida nomida «password» bo‘lgan kalit bo‘lsa LAPS bo‘limi butunlay rad etiladi; saqlanadigan maydonlar ro‘yxati qat’iy (atribut belgisi va ikkita vaqt), shu sababli parol, tiklash kaliti va hisob ma’lumoti hech qachon saqlanmaydi. LAPS vaqt maydoni berilgan bo‘lsa, u yaroqli ISO 8601 vaqt bo‘lishi shart, aks holda bo‘lim `not_checked` bo‘ladi; `pass` uchun muddat dalil olingan vaqtdan keyin bo‘lishi va ikkala vaqt berilgan bo‘lishi kerak.

## Litsenziya

`trust/license-public.pem` ishonch kaliti. UI `.arkreq` activation request beradi: tashkilot, app version, hashed machine ID va vaqt; audit/credential ma’lumoti yo‘q. Issuer `issue-license` orqali shu organization/device IDga expiry bilan `.arklic` yaratadi. Litsenziya importi signature, tashkilot, device binding va muddatni tekshiradi.

Manba/laboratoriya rejimi `development`; faol tijorat litsenziyasi deb ko‘rsatilmaydi. `--enforce-license` ishga tushirilsa amaldagi litsenziyasiz yangi audit boshlanmaydi. Muddati tugaganida tarix va mavjud hisobot eksporti mavjud. Litsenziya sonli IP/audit limiti qo‘shmaydi; texnik maxHosts/concurrency yuklama chegaralari saqlanadi.

## Backup

UI alohida kamida 12 belgili parol bilan `.arkbak` yaratadi. Parolni fayldan alohida saqlang. Backup sirlarni ham shifrlangan holda o‘z ichiga oladi. Knowledge fayli backupda bo‘lsa restore trusted public key bilan qayta tekshiradi; bir xil sequence faqat bir xil hash bo‘lganda qabul qilinadi. Restore barcha sessiyalarni chiqaradi; tiklangan hisob bilan qayta kiriladi.

128 MiB dan katta backup ushbu formatning operatsion chegarasidan tashqarida. Katta tashkilotda retention/arxivlash yoki keyingi streaming backup integratsiyasi zarur. Bu tijorat qurilma soni cheklovi emas.
