# 4-bosqich. UAC, Secure Boot, AppArmor va AD maxsus parol siyosati

**Maqsad** — administrator tasdiqlagan konfiguratsiya dalillaridan to‘rtta yo‘nalish bo‘yicha natija chiqarish. Dalil import tarixi, qurilma tafsilotlari va texnik hisobotda ko‘rinadi.

**Format** — mavjud `POST /api/import` yo‘lida UTF-8 JSON `format=arkon-platform-evidence-v1`. `devices` obyektlari IP manzil, ixtiyoriy MAC va `windows`, `linux`, `activeDirectory` bo‘limlari bilan beriladi. Har bir bo‘limdagi ruxsat etilgan maydonlar baholanadi. Xulosada dalil qatori, fayl xeshi va manba qayd etiladi.

**Baholash** — `assessment` taqdim etilgan konfiguratsiyaning holatini bildiradi. `pass`, `finding`, `observed`, `not_applicable` va `not_checked` qiymatlari dalil doirasiga tegishli. Auditdagi asosiy holat dalil mavjud bo‘lsa `observed`, yetishmasa `not_checked` bo‘ladi. Import jonli audit qamrovi va tashkilot muvofiqligi hisobiga ijobiy natija qo‘shmaydi. Takrorlangan qurilma yozuvlaridan yangi baho chiqarilmaydi.

- [x] **Windows, WIN-22 va WIN-26.** UAC uchun `enableLua` hamda ixtiyoriy `consentPromptBehaviorAdmin`. Secure Boot uchun `enabled`, `disabled`, `unsupported` yoki `unknown` holatlari. [Microsoft UAC hujjati](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration/) · [Microsoft Secure Boot hujjati](https://learn.microsoft.com/en-us/powershell/module/secureboot/confirm-securebootuefi)
- [x] **Linux, LNX-15.** AppArmor yoqilganini va `enforce` hamda `complain` rejimidagi profillar sonini alohida baholash. Xizmat va jarayonlar himoyasi uchun bevosita dalil kerak. [Ubuntu AppArmor hujjati](https://ubuntu.com/server/docs/how-to/security/apparmor/)
- [x] **AD, AD-031.** Anonim maxsus parol siyosati ta’riflaridan murakkablik, qaytariladigan shaklda saqlash va sonli sozlamalar bo‘yicha natija chiqarish. Amaldagi hisob siyosati alohida dalil talab qiladi. [Microsoft parol siyosati obyektlari](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/1faec8c4-2d58-4b88-8af2-0022a0afe0a3)
- [x] **API, hisobot va sinov.** Yangi format odatiy JSON importidan ajratildi. Doira filtri, manba xeshi, takrorlar va yaroqsiz dalillar tekshirildi. Oflayn natija hisobotda va qurilma tafsilotlarida o‘qiladi. Audit yozuvi inventarning oxirgi kuzatuvini o‘zgartirmaydi.

## Windows tekshiruvi, 2026-12-08

- `scripts/check.ps1` frontend buildi, JavaScript sintaksisi, 20 ta frontend va 250 ta backend testidan o‘tdi. Texnik topshiriq DOCX faylidagi 316 kod va sarlavha katalog bilan mos.
- Alohida mahalliy ma’lumot katalogida uchta sun’iy qurilmaning sakkizta nazorati brauzer orqali ochildi. Doiradan tashqaridagi yozuv qabul qilinmadi. Inventar saqlandi va tarmoq auditi boshlanmadi. 1600×900 va 390×844 o‘lchamlarda manba tafsilotlari ochildi. Tor ekranda nazorat izohlari gorizontal surishsiz o‘qildi.
- Real Windows va Linux qurilmalaridan bevosita dalil yig‘ish hamda AD hisobi uchun amaldagi maxsus siyosatni laboratoriyada tasdiqlash ochiq.
