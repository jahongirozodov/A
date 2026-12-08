# 3-bosqich. Avtomatik qurilma inventari

**Maqsad** — ARKON Windows qo‘shnilar jadvalini mahalliy API orqali o‘qisin va operator belgilagan IP doirasini inventarga avtomatik yozsin. «Qurilmalar» sahifasida bir martalik o‘qish va har 60 soniyada yangilash mavjud bo‘ladi. Yangilash sahifadan chiqishda yoki sessiya tugaganda to‘xtaydi.

**Yondashuv** — Windows IP Helper kutubxonasining `GetIpNetTable2` funksiyasi IPv4 va IPv6 qo‘shni yozuvlarini beradi. Mavjud IP/MAC tekshiruvi, shifrlangan snapshot va inventar identifikatori qayta ishlatiladi. Qo‘shnilar jadvali Windows allaqachon kuzatgan qurilmalarni qamrab oladi. Bu dalil mustaqil xavfsizlik tekshiruvi va tarmoqning to‘liq qamrovi sifatida talqin qilinmaydi. [Microsoft IP Helper hujjati](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipnettable2)

- [x] `backend/arkon/windows_neighbors.py` IP Helper’dan chegaralangan yozuvlar ro‘yxatini oladi. Native xato va bo‘sh jadval alohida qaytariladi. ABI, IPv4/IPv6 va ajratilgan xotirani bo‘shatish sun’iy jadval bilan tekshirildi.
- [x] `POST /api/inventory/discover` admin va auditor uchun ochiq. IP/CIDR/oraliq talabi mahalliy jadvalni o‘qishdan avval tekshiriladi. Doiradagi yaroqli kuzatuvlar `source=neighbor_cache` bilan saqlanadi. Bir xil qurilma va interfeyslar qayta kuzatilsa, mavjud snapshot ID qaytadi. Bo‘sh natijada inventar tarixi saqlanadi. API sinovlari sessiya, manba, IP doirasi va takroriy o‘qishni qamrab oladi.
- [x] `src/desktop-runtime.js` mavjud «Qurilmalar» sahifasida doira, bir martalik aniqlash va avtomatik yangilashni ko‘rsatadi. Yangilash bir vaqtda bitta o‘qishni bajaradi va avtomatik oqim sahifa yoki sessiya yopilganda tugaydi. Qurilma tafsilotidan avvalgi dalilni ochish mumkin.
- [x] Windows gate, DOCX parity va alohida brauzer profili bilan foydalanuvchi oqimi tekshirildi. QA-06 bo‘yicha real qamrov qabul sinovi ochiq.

## Windows tekshiruvi, 2026-12-08

- Windows IP Helper shu kompyuterda mahalliy jadvalni muvaffaqiyatli o‘qidi. Jadval qiymatlari tekshiruv chiqishida ko‘rsatilmadi va saqlanmadi.
- Alohida ma’lumot katalogidagi FastAPI xizmatiga sun’iy jadval berildi. Chromium inventarda bir IP va ikki MACni ko‘rsatdi, doiradan tashqaridagi qatorni chiqardi, 60 soniyadan keyin oldingi snapshot IDni oldi va «To‘xtatish»dan so‘ng so‘rov yubormadi. Qo‘shimcha brauzer sinovi bo‘sh natija, xato, sessiya tugashi va sahifa almashganda kechikkan javob holatlarini qamrab oldi.
- `scripts/check.ps1` frontend buildi, JavaScript sintaksisi, 20 ta frontend va 172 ta backend testidan o‘tdi. DOCX bilan 316 ta talab kodi va sarlavhasi mos.
