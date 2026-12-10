# SBOM va uchinchi tomon zaifliklarini oflayn tekshirish (SEC-17, SEC-18)

Ikki alohida vosita bor. Ikkalasi ham faqat Python standart kutubxonasi bilan ishlaydi va hech qayerga ulanmaydi.

| Vosita | Vazifasi | Natija |
|---|---|---|
| `scripts/generate_sbom.py` | CycloneDX 1.6 SBOM: manba fayllaridan (lock, shriftlar, `package.json`, CPython konstantalari) | `docs/SBOM.source.cdx.json` |
| `scripts/dependency_audit.py` | SBOMdagi Python paketlarini operator keltirgan OSV advisory fayli bilan solishtirish | hisobot va chiqish kodi |

`docs/SBOM.cdx.json` — boshqa fayl: u `scripts/package_portable.py` tomonidan **yig‘ilgan** Windows paketining haqiqiy wheel fayllaridan tuziladi. `docs/SBOM.source.cdx.json` esa manba daraxtidan tuzilgan va paket yig‘ilmasdan ham yangilanadi. Ular bir-birining o‘rnini bosmaydi; litsenziya ma’lumoti birinchisidan olinadi.

## SBOMda nima bor

- Bundled CPython (versiya, URL, SHA-256) va `requirements-windows.lock` dagi har pinlangan paket: nom, versiya, `purl`, lockda qabul qilingan artefakt SHA-256 qiymatlari, to‘g‘ridan-to‘g‘ri talabmi, bog‘liqlik qirralari (`# via` qatorlaridan).
- Build vositalari (`requirements-build-windows.lock`, `requirements-bootstrap-windows.lock`) `scope: excluded` bilan: ular mahsulotga kirmaydi.
- `package.json` bog‘liqliklari (bugun 0 ta) va `assets/fonts` dagi shrift fayllari: SHA-256 va litsenziya (OFL-1.1, Apache-2.0).
- Litsenziya manbalari tartibi: `docs/SBOM.cdx.json` → `docs/WINDOWS_RUNTIME_PROVENANCE.json` (wheel metadatasi: ifoda, maydon yoki `License ::` klassifikatorlari) → (faqat `--use-installed` bilan) joriy Python muhiti metadatasi. Hech qaysi manba aytmasa, litsenziya **yozilmaydi** va komponent `arkon:componentsWithoutLicence` ro‘yxatiga tushadi. Litsenziya matndan taxmin qilinmaydi.

## SBOMda nima yo‘q

Python wheel ichidagi uchinchi tomon JavaScript (masalan NiceGUI front-end kutubxonalari), Windows, .NET, WebView2 va brauzer sanab chiqilmagan. Node.js faqat build vositasi; mahsulotda npm bog‘liqligi yo‘q. Bu `arkon:notEnumerated` xossasida ham yozilgan.

## Yangilash

```
python scripts/generate_sbom.py            # docs/SBOM.source.cdx.json ni qayta yozadi
python scripts/generate_sbom.py --check    # fayl eskirgan bo‘lsa 1 bilan chiqadi
```

Lock, shrift yoki versiya o‘zgarganda SBOMni qayta yozish kerak: `backend/tests/test_supply_chain.py` dagi `test_the_committed_file_is_current` aks holda to‘xtaydi. Natija vaqt tamg‘asiz va bir xil kirishda bir xil: seriya raqami mazmundan olinadi. Vaqt tamg‘asi kerak bo‘lsa `--timestamp` yoki `SOURCE_DATE_EPOCH`.

## Zaifliklarni tekshirish

Ma’lumot **tashkilot tomonidan keltiriladi**; vosita uni o‘zi yuklamaydi.

1. Internetga ulangan, ishonchli kompyuterda OSV `PyPI` ma’lumotini oling (`https://osv.dev`, `PyPI` ekotizimi: umumiy arxiv yoki kerakli paketlar uchun alohida yozuvlar). Yozuvlar OSV sxemasida bo‘lishi kerak.
2. Faylni (yoki papkani) tashqi tashuvchi bilan ish kompyuteriga o‘tkazing. Fayl yoki papka ichidagi fayllardan biri `{"generatedAt": "2026-12-10T00:00:00Z", "source": "...", "advisories": [ ... ]}` ko‘rinishida bo‘lsa, ma’lumot sanasi aniq bo‘ladi. Sanasiz ma’lumotda eng yangi `modified` sanasi olinadi.
3. Tekshiring:

```
python scripts/dependency_audit.py --advisories advisories/ --max-age-days 30 --json audit-report.json
```

### Natijalar

| Natija | Chiqish kodi | Ma’nosi |
|---|---|---|
| `vulnerable` | 1 | Kamida bir komponent versiyasi advisoryning ta’sirlangan versiyalari yoki oralig‘iga tushdi; tuzatilgan versiya ko‘rsatiladi |
| `inconclusive` | 2 | Hech narsa topilmadi, lekin «hech narsa ma’lum emas» deyish mumkin emas: ma’lumot yo‘q, bo‘sh, o‘qilmadi, PyPI yozuvi yo‘q, muddati o‘tgan yoki sanasi noma’lum, versiya yoki oraliq solishtirilmadi |
| `no_known_advisories` | 0 | Har komponent solishtirildi va moslik yo‘q. Bu «keltirilgan ma’lumotda shu sanada yo‘q» degani, **«xavfsiz» emas** |

Noma’lum hech qachon «toza» emas: o‘qib bo‘lmagan fayl, tushunilmagan oraliq turi, PEP 440 bo‘lmagan versiya natijani `inconclusive`ga tushiradi. `vulnerable` topilsa, ma’lumot eskirgan bo‘lsa ham bildiriladi. Qamrov natijadan alohida: hisobotdagi `notCovered` bundled CPython, shriftlar va wheel ichidagi JavaScript tekshirilmaganini aytadi (CPython uchun python.org xavfsizlik e’lonlarini qo‘lda kuzating).

### Tekshiruv tartibi (taklif)

Har reliz oldidan: `generate_sbom.py --check`, so‘ng yangi advisory ma’lumoti bilan `dependency_audit.py`. `vulnerable` topilmalar `docs/SECURITY_REVIEW.md` ro‘yxatiga ko‘ra baholanadi; `inconclusive` natija reliz uchun «tekshirilmagan» hisoblanadi.
