# Oflayn bilimlar va litsenziya

## Rollar

Audit kompyuterida faqat tekshiruvchi ochiq kalit bo‘ladi. Paket/litsenziya imzolash maxfiy kaliti alohida ishonchli issuer muhitida qoladi. ARKON avtomatik test kaliti yaratmaydi va demo litsenziyani faol deb ko‘rsatmaydi.

`python tools/offline_admin.py --help` va har bir subcommand `--help` aniq argumentlarni ko‘rsatadi. `keygen` private/public output pathni aniq talab qiladi, mavjud faylni bosmaydi, default private PEMni parol bilan shifrlaydi. `--unencrypted` faqat issuerning aniq qarori bilan ishlatiladi.

## Knowledge paketi

`.arkupd` ZIP: aniq UTF-8 `manifest.json`, uning raw 64-byte Ed25519 imzosi `manifest.sig`, `advisories.json`. Manifestda schema/dataSchema, monoton `sequence`, createdAt, min/maxAppVersion va fayl SHA-256 ro‘yxati. Builder inputi normalizatsiya qilingan advisory JSON ro‘yxatidir; NVD/MSRC internet feedlarini to‘liq avtomatik yuklash bu versiyada yo‘q.

Advisory: `id`, `product`, `versions` (aniq versiya satrlari), `severity`, `description`, `remediation`, `references`. Mahsulot+versiya mos kelishi candidate sifatida chiqadi; patch/backport/config dalilisiz confirmed CVE emas. Ishonchli manba va tarqatish huquqini issuer tasdiqlaydi.

Ochiq knowledge kalitini `trust/knowledge-public.pem`ga joylang va ilovani qayta ishga tushiring. Sozlamalar → Bilimlar bazasi orqali signed paketni import qiling. Mos kelmagan imzo/hash/schema/app version, path traversal, ZIP symlink va sequence rollback rad etiladi. Yangilash aktiv audit paytida bajarilmaydi.

## Litsenziya

`trust/license-public.pem` ishonch kaliti. UI `.arkreq` activation request beradi: tashkilot, app version, hashed machine ID va vaqt; audit/credential ma’lumoti yo‘q. Issuer `issue-license` orqali shu organization/device IDga expiry bilan `.arklic` yaratadi. Litsenziya importi signature, tashkilot, device binding va muddatni tekshiradi.

Manba/laboratoriya rejimi `development`; faol tijorat litsenziyasi deb ko‘rsatilmaydi. `--enforce-license` ishga tushirilsa amaldagi litsenziyasiz yangi audit boshlanmaydi. Muddati tugaganida tarix va mavjud hisobot eksporti mavjud. Litsenziya sonli IP/audit limiti qo‘shmaydi; texnik maxHosts/concurrency yuklama chegaralari saqlanadi.

## Backup

UI alohida kamida 12 belgili parol bilan `.arkbak` yaratadi. Parolni fayldan alohida saqlang. Backup sirlarni ham shifrlangan holda o‘z ichiga oladi. Knowledge fayli backupda bo‘lsa restore trusted public key bilan qayta tekshiradi; bir xil sequence faqat bir xil hash bo‘lganda qabul qilinadi. Restore barcha sessiyalarni chiqaradi; tiklangan hisob bilan qayta kiriladi.

128 MiB dan katta backup ushbu formatning operatsion chegarasidan tashqarida. Katta tashkilotda retention/arxivlash yoki keyingi streaming backup integratsiyasi zarur. Bu tijorat qurilma soni cheklovi emas.
