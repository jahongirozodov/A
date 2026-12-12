# ARKON Desktop — 2.0 mahsulot holati

Foydalanuvchi tasdiqlangan desktop dizaynini saqlab, GitHub bo‘lmasdan shu ish joyida davom ettirish va ishni to‘liq bajarishni buyurdi. 1.4 dagi faqat fixture prototipidan haqiqiy Python/NiceGUI/FastAPI lokal dasturiga o‘tish shu ko‘rsatma bilan ruxsatlangan. Kerakli runtime kutubxonalari va shifrlangan credential vault ushbu bosqichga kiradi.

## Tasdiqlangan kompozitsiya

Interfeys `DESIGN.md` v4 dizayn tizimiga asoslanadi: shadcn/ui shaklidagi komponentlar, PrimeNG ranglari (primary, secondary, severity), to‘q va yorug‘ mavzular, mahalliy Inter va JetBrains Mono, guruhlangan yig‘iladigan navigatsiya, bosh sahifadagi “Kuzatuv markazi” (guruhlar bo‘yicha qurilmalar xaritasi, qurilmalar to‘ri, jarayon va qolgan ishlar), saralanadigan zich jadvallar, tabli qurilma paneli va pan/zoom topologiya xaritasi. Xaritada faqat kuzatuv va mantiqiy guruhlar ko‘rsatiladi; fizik ulanish chizilmaydi. Shell CSS grid bilan oyna o‘lchamiga moslashadi; `design/approved-reference.png` (v1.3, 1672 × 941) tarixiy namuna sifatida saqlanadi. Animatsiyalar qisqa, o‘chiriladigan va reduced-motion afzalligini hurmat qiladi.

## Til

Interfeys, API xabarlari va hisobotlar o‘zbek (lotin, standart) va rus tillarida beriladi. Til sarlavhadagi tugma yoki Sozlamalar → Umumiy orqali darhol almashadi, hisobot tili esa Hisobotlar sahifasi va eksport oynasidagi «Hisobot tili» tanlovida, so‘rovda yoki shablonda tanlanadi (fayl tili interfeys tiliga bog‘liq emas); bitta auditdan ikki tilda hisobot olish mumkin. Saqlangan audit, snapshot va JSON kalitlari o‘zgarmaydi. Katalogsiz matn o‘zbekcha ko‘rsatiladi va hisobotda sanaladi, uydirma yoki bo‘sh tarjima qo‘yilmaydi. Ruscha matn ona tilida so‘zlashuvchi ko‘rigidan o‘tmagan, dalil gaplarining bir qismi hali o‘zbekcha (`docs/I18N.md`).

## Haqiqiy audit

Bir Start: ruxsatli scope → preflight → discovery → mavjud read-only collectorlar → dalillar → qamrov → tarix/hisobot. Har bir tekshiruvda manba, vaqt, dalil va cheklov bor. Ochiq port to‘liq ichki audit emas. Hisob berilmagan aktiv limited, javob yo‘qligi unreachable, noma’lum nazorat pass emas. CVE versiya mosligi candidate bo‘lib qoladi.

Domain Admin ixtiyoriy, faqat AD uchun. Windows hisoblari WinRM HTTPS orqali, Linux hisoblari tekshirilgan SSH host key orqali, AD LDAPS orqali, SNMP faqat v3 authPriv orqali, ONVIF faqat tekshirilgan HTTPS orqali ishlaydi. Berilmagan host key/ishonch/huquq avtomatik chetlab o‘tilmaydi. SCADA/ASUTP ko‘lamga kirmaydi.

## Desktop va lokal xizmat

NiceGUI/pywebview native qobig‘i va ayni HTML interfeys bor. Standalone lokal brauzer rejimi ham mavjud. Yangi audit oynasi va Sozlamalar → Umumiy shu kompyuterning o‘z tarmog‘ini (interfeys jadvalidan, paketsiz) faqat taklif sifatida ko‘rsatadi. Yangi audit oynasida doira maydoni bo‘sh bo‘lsa va bitta aniq tarmoq topilsa, u maydonga oldindan yoziladi; Sozlamalarda hech narsa oldindan yozilmaydi, taklif faqat bosilganda qo‘llanadi. Audit hech qachon o‘zi boshlanmaydi va taklif dalil emas. API faqat 127.0.0.1; server Host/Origin, sessiya, CSRF va RBACni tekshiradi. Tashqi domen, hosting, internet yoki AD a’zoligi asosiy auditga shart emas.

Birinchi mahalliy admin yaratiladi; tayyor parol yo‘q. Admin/auditor/viewer ilova rollari OS/Domain Admin huquqidan mustaqil. Parollar Argon2id, recordlar AES-GCM, Windows kaliti user-scoped DPAPI. Linuxdagi 0600 kalit faqat ishlab chiqish/laboratoriya variantining himoya modeli. SQLite indeks metama’lumoti shifrlanmagan; butun disk darajasida shifrlash deb da’vo qilinmaydi.

## Yetkazib berish ma’nosi

2.0 — haqiqiy backend va ishlaydigan audit oqimiga ega laboratoriya yetkazib berishi. Toza Windows, barcha vendorlar, katta tarmoq unumdorligi, raqamli imzolangan installer, mustaqil ko‘rik va TZning to‘liq qabul mezonlari hali tasdiqlanmagan. To‘liq TZ qabul qilingan deb belgilash mumkin emas. Qolgan talablar `docs/REQUIREMENTS_STATUS.md` va JSON katalogda ko‘rsatiladi.

`file://index.html` hali fixture ko‘rinishidir. Lokal xizmat orqali UI bootstrap muvaffaqiyatli bo‘lsa demo raqamlar to‘liq almashtiriladi. Xizmat majburiy bo‘lgan oynada ulanish xatosi demo fallback bilan yashirilmaydi. Tarix va reportda fixture, import va tarmoq dalillari aralashtirilmaydi.
