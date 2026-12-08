# 6-bosqich. Ubuntu, RPM tuzatish chegaralari va Windows UBR

- [x] `1.3` ma’lumot sxemasini qo‘shish. U 1.2 manba yozuvlari bilan birga emitent tekshirgan `ubuntu` va `rpm` tuzatish yozuvlarini qabul qiladi. 1.2 paketida bu turlar rad etiladi.
- [x] rpm 4.15 tartibini epoch, versiya, reliz, `~` va `^` qoidalari bilan amalga oshirish. Distributiv tegini (`el`, `fc`, `amzn`) relizga bog‘lash. Modul oqimi va tegsiz relizni noma’lum qoldirish.
- [x] RPM yig‘uvchisiga `%{SOURCERPM}` maydonini qo‘shish. Manba paket nomi va binar epoch bilan manba versiyasini kuzatuvga bog‘lash. `os-release` `ID` va asosiy `VERSION_ID` orqali reliz tanlash.
- [x] Ubuntu tuzatish chegarasini `ID=ubuntu`, kod nomi, dpkg manba paketi va Debian versiya tartibi bilan baholash. Boshqa Ubuntu reliz belgisi bo‘lgan versiyani solishtirmaslik.
- [x] Windows yig‘uvchisida `CurrentBuildNumber` va `UBR` qiymatlarini `StdRegProv` `Get*` metodlari bilan o‘qish. Build `Win32_OperatingSystem` bilan mos bo‘lsa, MSRC tuzatish buildi bilan solishtirish va NVD CPE nomiga to‘liq buildni qo‘yish.
- [x] Chegaraga yetgan natijalarni umumiy `fixThresholds` dalilida, qurilma oynasida va texnik hisobotdagi moslik asosida ko‘rsatish. Eski `debianFixThresholds` snapshotlari oynada o‘qiladi.
- [ ] Ubuntu CVE Tracker va Red Hat Security Data ma’lumotlarini emitent muhitida rasmiy manbadan yig‘ish. Bu ish uchun tashqi xizmatga kirish doirasi alohida kelishiladi.
- [ ] Real WinRM orqali UBR o‘qilishini, RHEL/Rocky/AlmaLinux va Ubuntu laboratoriya hostlarida RPM/dpkg manba dalilini tekshirish.

Tuzatish chegarasiga yetgan paket yoki build zaiflik yo‘qligini isbotlamaydi. U imzolangan manba yozuvi va audit dalili asosidagi kuzatuv. Nomzodlar auditor tasdig‘igacha topilma, xavf balli va muvofiqlik hisobiga kirmaydi.

## Tekshiruv

Linux ish muhitida (Python 3.13.18, Node.js 22.23.5) frontend build va sintaksis tekshiruvi, 22 ta frontend va 346 ta backend testi o‘tdi (5 tasi platformaga bog‘liq sabab bilan o‘tkazib yuborildi). Sinovlar sintetik yozuvlar va sinov kalitidan foydalandi. Tashqi xizmat, real Windows, RHEL yoki Ubuntu hostiga ulanish bajarilmadi. Asl DOCX bu muhitda mavjud emas, shuning uchun `scripts/check_requirements.py` bajarilmadi. Windowsda `scripts/check.ps1` va native oyna tekshiruvi keyingi qadam.
