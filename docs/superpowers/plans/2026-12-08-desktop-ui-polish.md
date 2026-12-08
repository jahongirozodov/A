# ARKON Desktop interfeysi ko‘rigi va takomillashtirish

**Maqsad** — tasdiqlangan 1672 × 941 kompozitsiyada bosh sahifa ko‘rsatkichlari, topilmalar filtri, klaviatura navigatsiyasi va tor ekranda foydalanishni yaxshilash.

**Ko‘rik natijasi** — kritik ko‘rsatkich umumiy topilmalar ro‘yxatini ochgan. Qamrov va muvofiqlik chiziqlari ma’lumot kelganda yo‘qolgan. Davriy yangilanishda qator tugmasi fokusi uzilgan. Tor ekrandagi avtomatik masshtab tugmalar va yozuvlarni o‘qishni qiyinlashtirgan.

- [x] **Bosh sahifa.** Xavf qatorlari va kritik ko‘rsatkich mos darajadagi faol topilmalarni ochadi. Xavf hisobi va ustuvor ro‘yxat bartaraf etilgan hamda noto‘g‘ri ijobiy yozuvlarni chiqarib tashlaydi. Qamrov va muvofiqlik chiziqlari hisoblash uchun ma’lumot bo‘lganda ko‘rinadi.
- [x] **Ish ro‘yxatlari.** Natija soni ko‘rinadi va o‘zgarsa ekran o‘quvchiga e’lon qilinadi. Filtrlarni tozalash fokusni qidiruvga qaytaradi. Importdagi daraja yozuvlari umumiy filtrga tushadi.
- [x] **Fokus va oynalar.** Bo‘lim almashganda fokus sarlavhaga o‘tadi. Davriy yangilanishda fokus, kursor va o‘qish joyi saqlanadi. Tafsilotni Escape bilan yopish fokusni ochgan tugmaga qaytaradi. Majburiy kirish oynasi ochiq qoladi va kechikkan javob boshqa bo‘limni ochib yubormaydi.
- [x] **Tor ekran.** 620 CSS pikselgacha ochiladigan kattalashtirish boshqaruvi asl o‘lchamda ko‘rish va yon tomonga surishni ta’minlaydi. Bo‘lim tanlanganda sarlavha ko‘rinadigan joyga keladi. Ekranga sig‘dirish amali dastlabki masshtabga qaytaradi.

## Tekshiruv

- Mahalliy `scripts/check.ps1` orqali build, JavaScript sintaksisi, 21 ta frontend va 250 ta backend testi o‘tdi.
- Chrome’da alohida profilda 12 ta qurilma va 4 ta sintetik topilma import qilindi. Xavf filtrlari, natija soni, topilmani bartaraf etish, fokusning saqlanishi, tafsilot oynasi, kirish qulfi va tor ekranda bo‘limni ochish tekshirildi. Tashqi so‘rov yoki tarmoq auditi boshlanmadi.
- Brauzer maketida sakkizta fokus sinovi o‘tdi. 390 px kenglikda sensorli va klaviaturali surish, 620 va 621 px chegarasi hamda 1440 va 1920 px kenglikdagi asl kompozitsiya tekshirildi.
- Dizayn tekshirgichi HTML shablonidagi sarlavhalarni 16 px deb baholadi. Brauzerda yuklangan CSS bilan sarlavha va asosiy yozuvlar o‘lchamlari tekshirildi. Windows’ning alohida WebView oynasi bu sinovga kiritilmadi.
