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
- `1.6` sxemasi 1.5 yozuvlariga qo‘shimcha CVSS, KEV va EPSS to‘plamlarini, vendor xabarnomasi raqamini, manbalar tavsifini, Nuclei shablonlari katalogini hamda `full`/`delta` yangilanish turini qabul qiladi ([1.6 sxema](#baholar-vendor-xabarnomalari-va-nuclei-katalogi-16-sxema-vul-03-08)).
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

Ubuntu CVE Tracker va Red Hat Security Data ma’lumotlarini tarmoqdan avtomatik yuklab olish qo‘shilmagan: 1.6 sxemada `collect-vendor` emitent saqlagan fayllarni mahalliy o‘qiydi ([quyida](#baholar-vendor-xabarnomalari-va-nuclei-katalogi-16-sxema-vul-03-08)). Emitent yozuvlarni rasmiy manbadan tekshirib tayyorlaydi.

### Baholar, vendor xabarnomalari va Nuclei katalogi (1.6 sxema, VUL-03…08)

`build-update --data-schema-version 1.6` paketi 1.5 yozuvlariga qo‘shimcha quyidagilarni qabul qiladi. Barcha ixtiyoriy fayllar imzolangan manifestning `files` ro‘yxatida bo‘ladi, shuning uchun ularning SHA-256 xeshi ham imzolangan. 1.5 va undan eski paketda bu fayllar yoki maydonlar rad etiladi.

| Qism | Fayl yoki maydon | Mazmuni |
|---|---|---|
| CVSS | `cvss.json` | CVE bo‘yicha CVSS 3.1 va 4.0 vektorlari va bazaviy ballari, har biri o‘z manbasi va sanasi bilan. Vektor tahlil qilinadi va tekshiriladi; 3.1 ball qayta hisoblanib faqat nomuvofiqlikni belgilash uchun solishtiriladi, hisoblangan ball bilan almashtirilmaydi; 4.0 ball esa faqat vektor yaroqliligi tekshirilib saqlanadi. |
| KEV | `kev.json` | CISA KEV: `cveID`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`, katalog versiyasi va chiqarilgan sanasi. |
| EPSS | `epss.json` | FIRST EPSS: `score`, `percentile`, model versiyasi va model sanasi (30 kundan eski ma’lumot «eskirgan» deb belgilanadi va ustuvorlikka qo‘shilmaydi). |
| Vendor xabarnomalari | `advisory` maydoni (`debian`, `ubuntu`, `rpm` yozuvlarida) | Tuzatish chegarasi bilan birga vendor xabarnomasi raqami: Debian `DSA-`/`DLA-`, Ubuntu `USN-`, Red Hat `RHSA-`, Rocky `RLSA-`, Alma `ALSA-` va boshqalar. Raqam faqat izlanuvchanlik uchun; baholanadigan narsa tuzatish chegarasi va distributivning dpkg yoki rpm tartibidagi taqqoslashidir. Boshqa vendor yoki relizga tegishli raqam rad etiladi. |
| Nuclei | `nuclei-catalogue.json`, `templates/<id>.yaml` | Ko‘rib chiqilgan shablonlar katalogi: shablon `id`, fayl xeshi, ko‘rib chiquvchi, ko‘rib chiqilgan sana, ruxsat etilgan teglar. |
| Manbalar | `sources[]` | `name`, `url` (https), `retrievedAt`, `license`, `redistribution` (`approved`, `pending`, `not_approved`), ixtiyoriy `records`. Interfeysda «Ma’lumot manbalari va tarqatish shartlari» jadvalida ko‘rinadi. |
| Yangilanish turi | `updateType`, `baseSequence`, `baseSha256` | `full` (standart) yoki `delta`. `baseSha256` arxiv baytlarining xeshi emas, bazaviy paketning mazmun xeshi (pastga qarang). |

**Uchta ma’lumot to‘plami mustaqil.** Paketda KEV bo‘lmasa KEV holati «noma’lum» bo‘ladi, «ro‘yxatda yo‘q» emas. To‘plam yuklangan bo‘lib, CVE unda uchramasa, bu shu to‘plamning sanasi bo‘yicha «ro‘yxatda yo‘q» yoki «bahosi yo‘q» degani; ekspluatatsiya yo‘qligini bildirmaydi. Bazaning o‘zi 30 kundan eski bo‘lsa interfeysda «Eskirgan» belgisi chiqadi.

**KEV va EPSS faqat ko‘rib chiqish tartibini o‘zgartiradi.** Ular xavf matritsasida ehtimollikni oshiradi (RISK-04) va har bir omil alohida, manba va sana bilan tushuntiriladi. Ular versiya mosligi nomzodini hech qachon tasdiqlangan topilmaga aylantirmaydi, topilmalar hisobiga va muvofiqlik foiziga qo‘shilmaydi.

**To‘liq va delta paket.** Delta paketda faqat o‘zgargan fayllar bo‘ladi; o‘zgarmaganlari o‘rnatilgan bazaviy paketdan olinadi. `baseSequence` va `baseSha256` o‘rnatilgan paketga aynan mos kelmasa, bazaviy paketda ko‘rsatilgan faylning xeshi boshqa bo‘lsa yoki paket 1.6 bo‘lmasa delta rad etiladi. **Baza qanday nomlanadi.** `baseSha256` ZIP baytlarining xeshi emas: u paketning mazmun xeshi, ya’ni `{dataSchemaVersion, sequence, files}` (har bir faylning SHA-256 xeshi) kanonik JSON ko‘rinishining SHA-256 xeshi (holatda `contentSha256`). Delta ham barcha fayllarni e’lon qiladi, shuning uchun bir ketma-ketlikning to‘liq paketi, deltasi va o‘rnatishda yig‘ilgan arxivi bir xil mazmun xeshiga ega, ZIP ichidagi fayllar tartibi qanday bo‘lishidan qat’i nazar. Shu sababli zanjir ishlaydi: to‘liq 1 → delta 2 → delta 3. Emitent navbatdagi deltani o‘z to‘liq paketidan quradi. O‘rnatishda delta o‘zini o‘zi tekshiradigan to‘liq paketga yig‘iladi, shuning uchun zaxira va qayta tiklash bazaviy paketga muhtoj emas. Yangi paket o‘rnatilganda oldingisi `previous.arkkb` sifatida saqlanadi; **Sozlamalar → Bilim va litsenziya → Oldingi bazaga qaytarish** (`POST /api/knowledge/rollback`, faqat administrator) ikkala paketni qayta tekshiradi va ularni bir amalda almashtiradi. O‘rnatish va qaytarish faol audit paytida bajarilmaydi; audit boshida tekshirilgan paket nusxasi yakungacha qo‘llanadi.

```powershell
python tools/offline_admin.py collect-kev --input C:/issuer/raw/known_exploited_vulnerabilities.json --retrieved-at 2026-12-08T09:00:00Z --output C:/issuer/kev.json
python tools/offline_admin.py collect-epss --input C:/issuer/raw/epss_scores.csv.gz --retrieved-at 2026-12-08T09:00:00Z --advisories C:/issuer/publishers.json --output C:/issuer/epss.json
python tools/offline_admin.py collect-cvss --nvd-response C:/issuer/raw/nvd-page-1.json --nvd-response C:/issuer/raw/nvd-page-2.json --output C:/issuer/cvss.json
python tools/offline_admin.py collect-vendor --debian-list C:/issuer/raw/DSA-list --debian-release bookworm --ubuntu-notices C:/issuer/raw/notices.json --ubuntu-release noble --output C:/issuer/vendor.json
python tools/offline_admin.py collect-vendor --oval C:/issuer/raw/rhel-9.oval.xml --oval-kind rpm --oval-release rhel-9 --output C:/issuer/vendor-rhel9.json
python tools/offline_admin.py catalogue-nuclei --templates-dir C:/issuer/reviewed-templates --reviews C:/issuer/reviews.json --output-dir C:/issuer/nuclei
python tools/offline_admin.py build-update --data-schema-version 1.6 --advisories C:/issuer/publishers.json --advisories C:/issuer/vendor.json --cvss C:/issuer/cvss.json --kev C:/issuer/kev.json --epss C:/issuer/epss.json --nuclei-dir C:/issuer/nuclei --sources C:/issuer/sources.json --private-key C:/issuer/private.pem --sequence 12 --output C:/issuer/knowledge-12.arkupd
python tools/offline_admin.py build-update --data-schema-version 1.6 --update-type delta --base-package C:/issuer/knowledge-12.arkupd --advisories C:/issuer/publishers.json --advisories C:/issuer/vendor.json --cvss C:/issuer/cvss.json --kev C:/issuer/kev-new.json --epss C:/issuer/epss.json --nuclei-dir C:/issuer/nuclei --sources C:/issuer/sources.json --private-key C:/issuer/private.pem --sequence 13 --output C:/issuer/knowledge-13.arkupd
```

- `collect-kev`, `collect-epss`, `collect-cvss`, `collect-vendor` va `catalogue-nuclei` faqat mahalliy fayllarni o‘qiydi, tarmoqqa chiqmaydi va hech narsa yuklab olmaydi. Xom fayllarni emitent rasmiy manbadan o‘zi, internetga ulangan muhitda oladi. Yuklab olinadigan kod yoki tashqi kutubxona qo‘shilmagan.
- Tuzatish versiyasi yoki chegarasi aniq berilmagan, bir nechta chegarani nomuvofiq beradigan, modul oqimi (`module`) belgisi bor, inkor sharti (`negate`) bilan yozilgan yoki tarkibi tanilmagan OVAL/xabarnoma yozuvi o‘tkazib yuboriladi va hisobotda sanaladi; ularga taxminiy chegara qo‘yilmaydi. OVAL fayllarida `DOCTYPE` rad etiladi. Bir CVE, paket va reliz uchun bir nechta chegara uchrasa, eng yuqori tuzatish versiyasi qoldiriladi. Modul oqimlari qo‘llanmaydi: ularning versiyasi noma’lum bo‘lib qoladi.
- `--base-package` bazaviy **to‘liq** paketni ko‘rsatadi (o‘sha ketma-ketlik uchun, qurilmada o‘rnatilgan). Delta fayl bazaviy bo‘la olmaydi, chunki u yolg‘iz o‘zi o‘rnatilmaydi: emitent delta tuzishi mumkin bo‘lgan har bir ketma-ketlikning to‘liq paketini saqlab qo‘yishi kerak (masalan, 13-delta uchun 12-to‘liq paketni).
- `--sources` talab qilinadi. Manbaning `redistribution` qiymati `approved` bo‘lmasa, `build-update` paketni faqat `--internal-only` bilan yig‘adi. Qiymat emitentning huquqiy xulosasi: ARKON uni o‘zi aniqlamaydi va tekshira olmaydi.
- `build-update` paketni yig‘gach shu paketni vaqtinchalik bazaga o‘rnatib tekshiradi (imzo, xesh, sxema, shablon darvozasi, delta bazasi).

#### Nuclei shablonlari (VUL-07, VUL-08)

Nuclei ixtiyoriy, alohida o‘rnatiladigan tashqi dastur. ARKON uni yuklab olmaydi, o‘rnatmaydi, yangilamaydi va `PATH` dan **qidirmaydi**: faqat administrator Sozlamalarda ko‘rsatgan mutlaq yo‘ldagi fayl va shu fayl uchun qadalgan SHA-256 xeshi bilan ishlatiladi. Fayl oddiy fayl bo‘lishi va boshqa foydalanuvchilar yoza olmasligi kerak; xesh aniqlashda ham, har bir skandan oldin ham tekshiriladi va mos kelmasa fayl ishga tushirilmaydi (almashtirilgan fayldan himoya). Eslatma: xeshni qayta tekshirish va jarayonni ishga tushirish orasida juda qisqa vaqt oralig‘i qoladi (TOCTOU); u fayl boshqa foydalanuvchilar yoza olmaydigan bo‘lishi sharti bilan qabul qilinadi, shuning uchun Nuclei fayli va uning papkasiga faqat administratorga yozish huquqini bering. Yo‘l va xesh belgilanmagan, fayl yo‘q yoki xesh mos emas bo‘lsa Sozlamalarda tegishli holat («Yo‘l va xesh belgilanmagan», «Fayl topilmadi», «Xesh mos emas») ko‘rinadi; bu xato emas, boshqa tekshiruvlar ishlayveradi. Nuclei Sozlamalarda yoqilmaguncha ishlamaydi (standart holda o‘chirilgan). Nuclei shablon tekshiruvi V2 (xavfsiz tasdiqlash) qadami hisoblanadi: u faqat amaldagi yozma ruxsat yozuvi (kim ruxsat bergan, hujjat, doira, istisno, muddat) va shu auditda operatorning aniq tasdig‘i bilan ishga tushadi; aks holda qadam oddiy sabab bilan o‘tkazib yuboriladi. Ekspluatatsiya (E) darajasi bu dasturda mavjud emas.

- Faqat imzolangan paketdagi, ko‘rib chiquvchi nomi va sanasi bilan tasdiqlangan shablonlar ishlatiladi. Har bir shablon uchun id, fayl SHA-256 xeshi, ko‘rib chiquvchi, ko‘rib chiqilgan sana va ruxsat etilgan teglar katalogda bo‘ladi. Xesh mos kelmasa, teg ruxsat etilganlardan tashqarida bo‘lsa yoki paket imzosiz bo‘lsa shablon rad etiladi.
- Shablon darvozasi qurishda, o‘rnatishda va shablon skanerga berilishidan oldin qayta ishlaydi. So‘rov yo‘li `{{BaseURL}}` yoki `{{RootURL}}` bilan boshlanadi va undan keyin faqat `/` yoki `?` kelishi mumkin: `{{BaseURL}}@boshqa-host/x`, `{{BaseURL}}:81/x`, `{{BaseURL}}.boshqa.uz/x` yoki ikkinchi o‘zgaruvchi so‘rovni boshqa manzilga yo‘naltirgani uchun rad etiladi; yo‘lning qolgan qismida o‘zgaruvchi bo‘lmaydi. Imzo shablon xavfsizligini kafolatlamaydi, shuning uchun bu tekshiruv ko‘rib chiqilgan va imzolangan shablonlarga ham qo‘llanadi. Extractor `cookie`, `token`, `authorization`, `session`, `password` kabi nomli sarlavha yoki namunani yig‘ishi mumkin emas; skaner qaytargan qiymatda shunday so‘z bo‘lsa, u dalilga `[yashirilgan]` bo‘lib yoziladi. `intrusive`, `dos`, `fuzz`, `brute`, `exploit`, `default-login`, `oast`, `headless`, `code`, `javascript`, `workflow`, `sqli`, `xss`, `lfi`, `rce` va shunga o‘xshash teglar, `GET` va `HEAD` dan boshqa metod, so‘rov tanasi, `raw`, `payloads`, redirectlarga ergashish, workflow, code, headless, javascript, dns/tcp/file/ssl/network bo‘limlari rad etiladi. Shablonni o‘qiydigan sodda YAML o‘quvchisi tushunmagan hamma narsani rad etadi.
- Nuclei faqat ruxsat etilgan doiradagi, istisnolarga tushmaydigan, http/https va audit boshida topilgan portlar uchun ishga tushadi; maqsadlar soni 8 tagacha. Bir vaqtda bitta jarayon, tozalangan muhit (proksi va foydalanuvchi sozlamalarisiz, yozish faqat shaxsiy vaqtinchalik papkada). So‘rovlar tezligi, bir vaqtdagi shablonlar, umumiy va bitta so‘rov vaqti chegaralangan (Sozlamalarda 1–50, 1–10, 10–900 va 3–60). Bekor qilish yoki vaqt tugashi jarayonni to‘xtatadi. JSONL chiqishi 4 MiB, bitta qator 64 KiB va 200 ta moslik bilan chegaralangan; maqsad va shablon id katalogdagi aniq qiymatga mos kelmasa natija qabul qilinmaydi.
- Natija topilma emas: u dalilli V1 CVE nomzodi (`source: nuclei`, `matchStatus: candidate`). Shablon ekspluatatsiya qilmaydi va nomzod tasdiqlangan deb belgilanmaydi.
- Hozirgi cheklov: audit pauzaga qo‘yilsa, ishlab turgan Nuclei jarayoni to‘xtatiladi; shu qurilma uchun `NUCLEI-SCAN` tekshiruvi `not_checked` bo‘ladi (hech qachon `pass` emas) va pauzadan keyin qayta ishga tushirilmaydi. Natijasi to‘liq bo‘lmagan, qisman rad etilgan yoki xato bilan tugagan skaner ham `pass` bermaydi.

### Bazadan qidirish va noaniq moslik (VUL-01, VUL-02)

**Sozlamalar → Bilim va litsenziya → Bazadan qidirish** (`GET /api/knowledge/search?q=…`) o‘rnatilgan imzolangan paketdan CVE raqami (`CVE-2026-99010`), mahsulot nomi (qismi ham bo‘ladi) yoki to‘liq CPE 2.3 nomi bo‘yicha qidiradi. Natijada CVE, mahsulot, manba, vendor tuzatishi, xabarnoma raqami va baholar ko‘rinadi; baza ketma-ketligi va sanasi ko‘rsatiladi. Natija faqat shu paketdagi yozuvlarni ko‘rsatadi; yozuv yo‘qligi zaiflik yo‘qligini bildirmaydi.

Inventar nomi bilan CPE o‘rtasidagi `binding` jadvali ham imzolangan. Inventar nomi katta-kichik harf, bo‘shliq va ajratgich farqisiz normallashtiriladi va dalil turi bilan birga kalit bo‘ladi. Bir inventar yozuviga bir nechta turli bog‘lanish mos kelsa, ARKON birini tanlamaydi: bunday yozuv noaniq deb qayd etiladi va CVE nomzodi sifatida da’vo qilinmaydi. Versiya oralig‘i tartibi aniq bo‘lmasa (masalan, vendorning maxsus tartibi yoki ichki wildcard), moslik tasdiqlangan deb hisoblanmaydi: shunday CVE nomzod sifatida, sababi (`ambiguity`) bilan, har bir kuzatuv uchun ko‘pi bilan 25 tagacha ko‘rsatiladi, ortig‘i «ko‘rsatilmagan» yozuvida sanaladi. Nomzod jadvalida «Noaniqlik sababi» matni va ustuvorlik omillarida «Versiya mosligi» qatori chiqadi.

### Rasmiy manbalar va tarqatish shartlari

Quyidagi manzillar va shartlar xotiradan keltirilgan. Bu ish muhitida ularga ulanilmagan va ochilmagan, shuning uchun mazmuni, formati va joriy shartlari **tekshirilmagan**. Emitent har bir manbaning joriy shartlarini rasmiy sahifadan o‘qib, `sources[].redistribution` qiymatini o‘zi belgilaydi. Quyidagi tuzuvchi (parser)lar shu manbalarning umumiy formatiga qarab yozilgan; haqiqiy fayllar bilan sinab ko‘rilmagan, shuning uchun birinchi haqiqiy faylda hisobot (`reports`) va o‘tkazib yuborilgan yozuvlar sonini tekshiring.

| Manba | Rasmiy manzil | Shartlar bo‘yicha eslatma |
|---|---|---|
| NVD (CVE, CVSS, CPE) | https://nvd.nist.gov/developers/vulnerabilities | AQSH hukumati ma’lumoti; NIST manba ko‘rsatish va «mahsulotni NVD tasdiqlamagan» izohini so‘raydi. Uchinchi tomon ma’lumoti alohida shartlarga ega bo‘lishi mumkin. |
| Microsoft MSRC | https://github.com/Microsoft/MSRC-Microsoft-Security-Updates-API | Microsoft API shartlari; tarqatish alohida tasdiqlanadi. |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | AQSH hukumati ma’lumoti; emitent sahifadagi foydalanish shartini tasdiqlaydi. |
| FIRST EPSS | https://www.first.org/epss/ | FIRST foydalanish va manba ko‘rsatish shartlari qo‘llanadi; emitent tasdiqlaydi. |
| Debian xavfsizlik kuzatuvchisi (DSA/DLA) | https://security-tracker.debian.org/tracker/ | Debian loyihasi shartlari; emitent tasdiqlaydi. |
| Ubuntu xavfsizlik xabarnomalari (USN) | https://ubuntu.com/security/notices | Canonical shartlari; emitent tasdiqlaydi. |
| Red Hat xavfsizlik ma’lumoti va OVAL | https://access.redhat.com/security/data | Red Hat shartlari; Rocky (https://errata.rockylinux.org/) va AlmaLinux (https://errata.almalinux.org/) uchun alohida. |
| Nuclei va shablonlar | https://github.com/projectdiscovery/nuclei · https://github.com/projectdiscovery/nuclei-templates | Dastur va shablonlarning litsenziyasi va muallifi har bir shablon bo‘yicha alohida tekshiriladi; katalogga faqat ko‘rib chiqilgani kiradi. |

Shipping (standart) bazada hech qanday CVE, ball yoki shablon uydirilmagan: paket o‘rnatilmaguncha «oflayn bilim paketi o‘rnatilmagan» deyiladi. Testlardagi `CVE-2026-99…`, `example.invalid` manzillari va «test fixture» manbalari sun’iy.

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

### Litsenziya holatlari (SET-21)

Imzo har doim birinchi tekshiriladi: faqat `trust/license-public.pem` bilan tasdiqlangan litsenziyaning mazmuni o‘qiladi. Dastur litsenziya tekshirishda tarmoqqa chiqmaydi va hech qayerga ma’lumot yubormaydi.

| Holat | Ma’nosi | Nima ko‘rsatiladi | Yangi audit va qayta tekshiruv (`--enforce-license`) |
|---|---|---|---|
| `none` | Litsenziya o‘rnatilmagan | Faqat holat | To‘xtatiladi |
| `unverifiable` | Ochiq kalit yo‘q yoki o‘qilmadi, imzo tekshirib bo‘lmaydi | Faqat holat; faylning hech qanday qiymati ko‘rsatilmaydi | To‘xtatiladi |
| `invalid` | Imzo tasdiqlanmadi (fayl o‘zgartirilgan yoki boshqa emitent) | Faqat holat va sabab; fayl ichidagi tashkilot, muddat va ID ko‘rsatilmaydi | To‘xtatiladi |
| `time_invalid`, `not_yet_valid` | Imzo to‘g‘ri, sanalar noto‘g‘ri yoki hali kelmagan | Egasi, muddati | To‘xtatiladi |
| `expired` | Imzo to‘g‘ri, muddati tugagan | Egasi, muddati va necha kun oldin tugagani | To‘xtatiladi |
| `wrong_organization`, `wrong_device` | Imzo to‘g‘ri, lekin boshqa tashkilot yoki qurilma uchun | Egasi, muddati | To‘xtatiladi |
| `valid` | Hammasi mos | Egasi, ID, berilgan va tugash sanasi, qolgan kun, imkoniyatlar, qurilmaga bog‘lanishi, SHA-256 | Ruxsat |
| `expiring` | `valid`, muddat 30 kundan kam | `valid` kabi va ogohlantirish | Ruxsat |

Tarix, inventar, topilmalar, hisobotlar va eksport hech qaysi holatda yopilmaydi. `--enforce-license` bo‘lmagan manba/laboratoriya rejimida hech narsa to‘xtatilmaydi, lekin holat shu jadval bo‘yicha ko‘rsatiladi. Litsenziya IP, qurilma yoki audit soniga sonli chegara qo‘ymaydi (TZ 18-bo‘lim); bitta audit uchun texnik chegaralar (`maxHosts` 65536, `concurrency` 64) litsenziyaga bog‘liq emas. Yaroqsiz fayl o‘rnatilmaydi: javob `license_<holat>` kodi va o‘zbekcha sabab bilan qaytadi, urinish `license.rejected` sifatida jurnalga yoziladi. Litsenziya mahalliy OS administratori nazoratidagi muhitda noqonuniy nusxalashni mutlaq to‘sa olmaydi.

Manba/laboratoriya rejimi `development`; faol tijorat litsenziyasi deb ko‘rsatilmaydi. `--enforce-license` ishga tushirilsa amaldagi litsenziyasiz yangi audit boshlanmaydi. Muddati tugaganida tarix va mavjud hisobot eksporti mavjud. Litsenziya sonli IP/audit limiti qo‘shmaydi; texnik maxHosts/concurrency yuklama chegaralari saqlanadi.

## Backup

UI alohida kamida 12 belgili parol bilan `.arkbak` yaratadi. Parolni fayldan alohida saqlang. Backup sirlarni ham shifrlangan holda o‘z ichiga oladi. Knowledge fayli backupda bo‘lsa restore trusted public key bilan qayta tekshiradi; bir xil sequence faqat bir xil hash bo‘lganda qabul qilinadi. Restore barcha sessiyalarni chiqaradi; tiklangan hisob bilan qayta kiriladi.

128 MiB dan katta backup ushbu formatning operatsion chegarasidan tashqarida. Katta tashkilotda retention/arxivlash yoki keyingi streaming backup integratsiyasi zarur. Bu tijorat qurilma soni cheklovi emas.

## Dastur yangilanishi paketi (SEC-13, SEC-14)

Imzolangan dastur paketi (`.arksw`) bilim paketidan alohida kalit bilan tekshiriladi: Ed25519 ochiq kalit `trust/software-public.pem` ga qo‘yiladi, maxfiy kalit emitentda qoladi va hech qachon mahsulotga, ZIPga yoki repozitoriyga kirmaydi. Kalit qo‘yilmagan bo‘lsa har qanday paket rad etiladi.

```
python tools/offline_admin.py build-software --private-key C:/issuer/software-private.pem --source-root . --version 2.0.2 --minimum-version 2.0.1 --sequence 3 --output C:/issuer/ARKON_2.0.2.arksw
python tools/offline_admin.py verify-software --public-key C:/issuer/software-public.pem --input C:/issuer/ARKON_2.0.2.arksw --current-version 2.0.1
```

Paket faqat ruxsat etilgan yo‘llarni (`backend/arkon/*.py`, `baselines/*.json`, `assets/fonts/*`, `index.html`, `run_arkon.py`, `docs/check-catalog.json`) o‘z ichiga oladi; `trust/`, ma’lumot papkasi, vault va asosiy kalitga tegmaydi. Imzo manifest baytlari ustidan olinadi, har fayl SHA-256 bilan tekshiriladi, `sequence` oshib borishi shart (eski yoki takroriy paket rad etiladi), versiya oralig‘i (`minimumVersion`, `maximumVersion`) va platforma mos kelishi kerak.

Qo‘llash tartibi: **Sozlamalar → Bilim va litsenziya → Yangilanish yuklash** (administrator) orqali paket qabul qilinadi (`POST /api/software-update`) va faqat saqlanadi; ilova yopilib qayta ishga tushganda `run_arkon.py` dastur kodi import qilinishidan oldin uni qayta tekshiradi, o‘zgaradigan fayllarni `previous/` ga nusxalaydi va almashtiradi. Yangi versiya xizmat holatiga yetsa tasdiqlanadi (brauzer rejimida API `lifespan`i, `--native` rejimda `run_arkon.attach_native` o‘rnatgan NiceGUI ishga tushirish ilgagi); yetmasa (qo‘llagan start va undan keyingi bitta start ham yetmasa) uchinchi ishga tushirishda oldingi fayllar qaytariladi. Administrator tasdiqlangan versiyani ham qaytarishi mumkin (`POST /api/software-update/rollback`).

Chegaralar: kompilyatsiya qilingan (PyInstaller) dastur fayllarini joyida almashtirib bo‘lmaydi, bunday tuzilmada paket qabul qilinmaydi va yangi installer ishga tushiriladi; haqiqiy imzolash kalitini yaratish, saqlash va aylantirish jarayoni tashkilot ishi; Windowsda qo‘llash va qaytarish yo‘li bu muhitda sinalmagan.
