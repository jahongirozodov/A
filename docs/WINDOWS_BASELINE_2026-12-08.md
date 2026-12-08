# Windowsdagi birinchi ishlab chiqish bosqichi

Sana: 2026-12-08. Ish joyi: `D:/ARKON-Desktop/source`, lokal tarmoqsiz Git tarmog‘i `codex/windows-foundation`.

## Manba va muhit

Asl source ZIP, Windows ZIP, DOCX va yo‘riqnoma `../inputs/`da nusxasi va SHA-256 manifesti bilan saqlandi. `source/` rivojlantiriladi, `portable/`dagi yetkazilgan dastur kodi tahrirlanmaydi. Interpreter kutubxonalari shu paketdan olinadi. Python importlari yaratgan cache fayllari release kodi sifatida hisoblanmaydi.

- Windows 11, build 26300.
- Node.js v22.21.0.
- Embedded Python 3.14.10 x64.
- Boshlang‘ich source commit: `ccdf99f`.
- Reja commit: `e86638c`; birinchi implementatsiya: `8b2cf38`.

## Boshlang‘ich va oraliq tekshiruv

Dastlab frontend build/syntax va 20/20 Node testi o‘tdi. Backend: 87 ta test, 1 failure va 1 error. Offline issuerning Windows codepage chiqishi JSONni buzgan; restore child esa embedded `_pth` sabab eski portable modulni yuklashi mumkin edi.

Yopiq localhost port bu hostda `10035` timeout qaytardi: .2, .5, 1, 1.5 va 2 soniyali kuzatuvlar. Bu o‘lchov actual refusal dalili emas. Ishlab chiqarish transport kodi timeout va `10061` refusalni to‘g‘ri ajratgani uchun o‘zgarmadi. Rad javobi va timeout xatti-harakatlari nazoratli socket chegarasida tekshirildi; haqiqiy localhost HTTP/TLS sinovlari saqlandi.

`8b2cf38` holatidagi umumiy `scripts/check.ps1` chiqish kodi 0: frontend build/syntax, 20/20 Node va 119/119 backend (23.630 soniya). Shundan keyingi mustaqil ko‘rik source namespace fallback, yaroqsiz CIM coverage va duplicate class ovozlarini topdi; ular alohida regressiya bilan tuzatiladi. Yakuniy natija quyida qayd etiladi.

## Shu Windowsda amalda bajarilgan

1. `run_arkon.py --native --data-dir D:/ARKON-Desktop/scratch/native-smoke` haqiqiy NiceGUI/pywebview/WebView2 oynasini ochdi. Computer Use accessibility va screenshotda Uzbek «ARKON’ni sozlash» formasi ko‘rildi. Hech qanday mahalliy administrator shu native sinovda yaratilmagan.
2. Native oynaning lokal `/dashboard` va `/api/bootstrap` endpointlari HTTP 200 qaytardi; `native=true`, `setupRequired=true`, `authenticated=false` kuzatildi. Oyna yopilgach parent jarayon ham yakunlangani tekshirildi.
3. Vaqtinchalik `Store`da tashkilot sozlamasi yozildi, yopildi va qayta ochildi. `master.key` `DPAPI1` himoyalangan formatda, saqlangan qiymat qayta o‘qildi. Bu shu Windows foydalanuvchisi bilan round-trip; boshqa hisob yoki boshqa kompyuterga ko‘chirish sinovi emas.
4. `scripts/start.ps1 -Browser -NoOpen -DataDir D:/ARKON-Desktop/scratch/browser-smoke` haqiqiy tashqi Uvicorn jarayonini ochdi. 7 ta HTTP oqimi tekshiruvi o‘tdi: genuine bootstrap; authsiz tarixga 401; faqat sinov katalogidagi vaqtinchalik admin; aniq `127.0.0.1` fixture auditi; real JSON eksport; 316 bandli katalog; saqlangan audit tarixi.
5. Nazoratli HTTP fixture uchun scope faqat `127.0.0.1`, bitta port va bitta host edi. Yakun `complete`, manba `network`, `demo=false`, aktiv `limited`. Ichki hisob berilmagani `AUTH-NOT-CONFIGURED=not_checked` bo‘lib qoldi. Atrof tarmoq yoki real WinRM/AD qurilmasi audit qilinmadi.
6. Brauzer xizmati to‘xtagach, uning `Store`i qayta ochilib auditning `complete` va `limited` natijalari saqlangani tekshirildi.
7. Talablar tekshiruvchisi asl DOCXga qarshi 316 kod va sarlavhaning mosligini tasdiqladi. `CON-01…12` qaytarildi, `CAM-03` va `LAN-05` matni tuzatildi. Barcha 316 acceptance flaglari `false` saqlandi.

## Qarorlar va ko‘rik

- Foydalanuvchi reja va ishni boshlashni topshirgani uchun mavjud arxitektura saqlandi, birinchi bosqich ijro qilindi. Bu tanlov o‘zgarsa qayta ishlab chiqish talab qilinadi; eski to‘liq tizim loyihasi bilan birlashtirish rejalashtirilmagan.
- Mustaqil faylli vazifalar parallel bajarildi, umumiy git index va yakuniy gate bosh ijrochida qoldi.
- TZdagi yonma-yon `Kod` ustunlari hisobga olindi. Faqat birinchi ustunni o‘qish 32 ta talabni tushirib qoldirishi o‘lchandi.
- Noma’lum CIM dalili ijobiy bahoga, duplicate dalil qo‘shimcha ijobiy ovozga aylantirilmaydi. Topilgan aniq salbiy dalil saqlanadi.

## Yakuniy gate

Umumiy gate:

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File scripts/check.ps1
```

Chiqish kodi 0: frontend build va JavaScript sintaksisi, 20/20 Node testi, 125/125 backend testi (24.090 soniya). So‘ng scoped ko‘rik all-null share yozuvini ham noma’lum deb saqlashni talab qildi. Faqat backend va uning regressiyasi o‘zgargani uchun shu tuzatishdan keyin backendning to‘liq to‘plami qayta bajarildi:

```powershell
../portable/runtime/python.exe -B -X utf8 scripts/dev.py test
```

Yakuniy kod: 125/125 backend, 27.412 soniya, chiqish kodi 0. Frontend kodi bu tuzatishda o‘zgarmadi. Yakuniy DOCX validator 316 kod va sarlavhaning mosligini qayta tasdiqladi; `git diff --check` o‘tdi.

Mustaqil ko‘rikdagi uchta muhim topilma yopildi: source namespace fallback; yaroqsiz/all-null dalilning checked/executedga o‘tishi; duplicate CIM klassidan bir nazoratga ikki ovoz. Har birida RED→GREEN regressiya bor. Scoped ko‘rik oxirgi all-null holati engine orqali `not_checked`, checked=0 va executed=0 bo‘lishini tasdiqladi.

Paketdagi `ldap3`/`pyasn1` eskirish ogohlantirishlari mavjud. Ayrim umumiy ishga tushirishlarda loopback TLS sinov serveri yopilgan ulanish uchun `WinError 10054` yozdi, tegishli testlar `ok` tugadi. Bu xabarlar yashirilgani yoki haqiqiy vendor sinovi o‘rniga qabul qilingani yo‘q.

Asl Windows ZIPdagi 4255 faylning har biri extracted portable nusxa bilan SHA-256 orqali solishtirildi: barcha asl fayllar o‘zgarmagan. Source testlari runtime ichida yangi cache fayllari yaratishi mumkin.

## Ishchi kirish va keyingi ish

`D:/ARKON-Desktop/START_ARKON.cmd` source kodini native rejimda, `START_BROWSER.cmd` brauzerda ochadi. Ikkalasi `D:/ARKON-Desktop/data`dan foydalanadi. Native dastur shu katalog bilan ochiq qoldirildi. Ish davomida diskdagi source o‘zgargan bo‘lsa, ishga tushib turgan jarayon yangi Python kodini keyingi ochilishda yuklaydi.

1-bosqichning lokal ishlab chiqish asosi tugadi. Keyingi paket — yo‘l xaritasining 2-bosqichi: reproducible Windows paketlash, offline WebView2, installer layout va update/rollback sinovlari. Real qurilmalar qabuli alohida qoladi.

## Ochiq mahsulot qabuli

Bu dalillar shu ishlab chiqish kompyuteriga va nazoratli localhost fixturelarga tegishli. Real WinRM/AD/SSH, vendor/model/firmware mosligi, NVR yozuv/retention, toza Windows offline installer, executable signing/update/rollback, katta tarmoq va 24 soat yuklama, to‘liq uz/ru, SEC-05 threat model va mustaqil xavfsizlik ko‘rigi ochiq. Tartib `ROADMAP.md`da.
