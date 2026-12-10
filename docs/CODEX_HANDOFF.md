# Davom ettirish — ARKON 2.0

GitHub shart emas. Ushbu loyiha papkasi to‘liq manba; ZIPni ochib shu joydan davom etish mumkin. `README.md`, `PRODUCT.md`, `DESIGN.md`, `ARCHITECTURE.md`, `REQUIREMENTS_STATUS.md`, `VALIDATION.md`ni o‘qing.

## Ishlaydigan asos

Lokal FastAPI API → AuditEngine → scope bilan chegaralangan TCP/HTTP/TLS/SSH/CIM/LDAPS/SNMPv3/ONVIF → shifrlangan Store → haqiqiy hisobot generatori. NiceGUI native qobig‘i `/dashboard`ni iframe orqali ochadi. Browser rejimi xuddi shu xizmatga ulanadi. Importlar yangi source=import snapshot yaratadi; ularni real skan deb ko‘rsatmaydi.

`src/desktop-runtime.js` faqat local bootstrapdan keyin eski fixture amallarini almashtiradi. `src/backend-client.js` CSRF/session transportini boshqaradi. `src/audit-view.js` ikkala adapter uchun ekran. Build ketma-ketligi: icons, fixture, view, app, backend-client, settings-panels, desktop-runtime. `src/settings-panels.js` Sozlamalar sahifasining sof (DOMsiz) belgilash va forma-o‘qish funksiyalarini beradi (`window.ARKONSettings`); `tests/settings-panels.test.mjs` uni tekshiradi. `index.html`ga qo‘lda o‘zgartirish kiritmang.

## O‘zgarmaydigan chegaralar

- Tasdiqlangan 1672 × 941 dizayn, telefonda uniform scale.
- Bitta audit oqimi, Domain Admin ixtiyoriy va faqat AD uchun.
- SCADA/ASUTP yo‘q; exploit, brute force, konfiguratsiya yozish yo‘q.
- Haqiqiy natijalar uydirilmaydi. Noma’lum/tekshirilmagan holat pass emas.
- Ochiq manba yoki production litsenziyasi faollashtirilgan deb ko‘rsatilmaydi; development rejimi alohida.
- Sirlar UI state/localStorage/log/reportga kirmaydi.
- Yakunlangan snapshot o‘zgarmas; finding workflow alohida.
- Restore/knowledge install/prune va start bir exclusive lock orqali muvofiqlashtiriladi. Restore ichida sessiyalar bekor qilinadi, start lock ichida qayta autentifikatsiya qiladi.

## Holat va keyingi qabul ishlari

Bu build avtomatik testlar va nazoratli loopback servislarida sinalgan. `VALIDATION.md` aniq dalil va cheklovlarni beradi. Windowsnative/DPAPI/WinRM, real AD/SSH, tarmoq uskunalari va NVR apparatlarida interop sinovi, imzolash, benchmark va mustaqil security review zarur. Ularni testdan o‘tdi deb yozmang.

Tarmoq xaritasi kuzatuv/guruhlash modeli; fizik LLDP/CDP topologiya hali tasdiqlanmagan. Bilimlar bazasining imzolangan importi ishlaydi, biroq to‘liq NVD/MSRC/vendor feed yig‘ish va tasdiqlangan Nuclei shablonlari kelgusidagi integratsiya.

## Buyruqlar

```bash
npm run build
npm run check
npm test
python -m unittest discover -s backend/tests -v
python run_arkon.py --browser
```

Windows native: `python run_arkon.py --native`. Imzolangan tijorat rejimi: `--enforce-license`. Paketni ishlab chiqish uchun `scripts/package_portable.py`; compiled EXE uchun `scripts/build_windows.ps1`; installer manbasi `scripts/arkon_setup.iss`. Build manbasi borligi Windowsda installer yaratilgan yoki imzolanganini anglatmaydi.
