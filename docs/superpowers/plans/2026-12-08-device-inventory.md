# 3-bosqich. Tarmoq qurilmalari inventarini boshlash

**Maqsad** — qurilmalar haqidagi mavjud kuzatuvlarni ARKON inventariga yuklash va bir IP manzili ortidagi turli qurilmalarni chalkashtirmaslik. Birinchi manba Windows qo‘shnilar keshidan oldindan eksport qilingan CSV fayl. Ish mavjud `POST /api/import` va `GET /api/inventory` orqali bajariladi.

**Yondashuv** — fayl importi, shifrlangan audit tarixi va «Qurilmalar» sahifasidan foydalanamiz. Windows eksportidagi IP, MAC, kesh holati va interfeys indeksi dalil sifatida saqlanadi. Kesh yozuvi qurilma hozir ishlayotgani yoki xavfsizlik tekshiruvi o‘tkazilganini bildirmaydi. Tarixdagi identifikatsiya manzil va dalildagi MAC juftligidan boshlanadi. MACsiz kuzatuv alohida vaqtinchalik yozuv bo‘lib qoladi. Turli manzillarda qayd etilgan MAC bo‘yicha avtomatik fizik birlashtirish keyingi ish.

## Ishlar

- [x] `inventory_identity.py` orqali IP/MAC yozuv kalitini bir xilda hosil qilish. MAC manzilining matn shakllari bitta formatga o‘tadi. Noto‘g‘ri, broadcast yoki multicast MAC identifikatsiya dalili sifatida ishlatilmaydi.
- [x] `imports.py` orqali Windows qo‘shnilar jadvali CSV faylini o‘qish. Mavjud scope filtri amal qiladi. Import manbasi, fayl SHA-256 qiymati va qator raqami saqlanadi. Turli MACli bir xil IP yozuvlari va ularning dalillari ajratiladi.
- [x] `storage.py`da mavjud audit snapshotlarini o‘zgartirmasdan inventar yozuvlarini dalil bilan ajratish. MACsiz kuzatuv IPga bog‘langan vaqtinchalik yozuv bo‘lib qoladi. Faqat tegishli tarmoq kuzatuvi «Yo‘qolgan» yoki «Qayta paydo bo‘lgan» holatini belgilaydi.
- [x] «Qurilmalar» sahifasida import yo‘lini va dalil manbasini ko‘rsatish. Mavjud rol va navigatsiya qoidalari qo‘llanadi. Taqqoslash hisobotlarida IP yonida MAC ham ko‘rsatiladi.
- [x] Nazoratli fayl orqali importdan inventargacha bo‘lgan oqimni, rollarni, eski yozuvlar mosligini va umumiy testlarni tekshirish.

## Qabul dalili

Bir IP va ikki turli MAC inventarda ikki yozuv beradi. O‘zgargan MAC uchun alohida identifikator va dalil tarixi saqlanadi. CSV kesh yozuvlari kuzatuv manbasi bilan saqlanadi. Qayta importda bir xil dalil ayni qurilmaga bog‘lanadi. Faylni qayta ishlashda yangi tarmoq so‘rovi kelib chiqmaydi. Qiyoslash sinovlari sun’iy dalillardan foydalanadi. QA-06 uchun real qamrov o‘lchovi ochiq.

## Windows tekshiruvi, 2026-12-08

- `scripts/check.ps1` frontend buildi, JavaScript sintaksisi, 20 ta frontend va 160 ta backend testidan o‘tdi.
- Alohida lokal profil bilan brauzerda CSV import qilindi. Bir IP manzilidagi ikki MAC uchun «Tafsilot» oynalari tegishli kesh holati va interfeysni ko‘rsatdi. Doiradan tashqaridagi qator chiqarildi. Yangi audit va tashqi tarmoq so‘rovlari kuzatilmadi.
- `scripts/check_requirements.py --source-docx` 316 ta talab kodi va sarlavhasining texnik topshiriq bilan mosligini tasdiqladi.
