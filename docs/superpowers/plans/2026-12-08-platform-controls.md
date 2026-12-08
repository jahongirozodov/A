# 4-bosqich. Windows, Linux va Active Directory nazoratlari

**Maqsad** — mavjud Windows CIM, Linux SSH va AD LDAPS dalillari asosida tekshiruv natijalarini aniq baholash. Birinchi paket Defender, BitLocker, SSH siyosati, vaqt sinxronizatsiyasi, SELinux va domenning asosiy parol siyosatini qamrab oladi.

**Yondashuv** — collectorlar qaytargan dalillar baholanadi. Ijobiy xulosa to‘liq va yaroqli dalilga tayanadi. Tasdiqlangan nomuvofiqlik `finding`, yetishmagan dalil `not_checked`, rad etilgan ruxsat `permission_denied` bo‘ladi. Tashkilot mezoni berilmagan AD sonli qiymatlari `observed` sifatida ko‘rsatiladi. Ish mavjud transport, vakolat va dalil formatlari doirasida bajariladi.

- [x] **Windows, WIN-07 va WIN-18.** Mavjud `AMServiceEnabled` qiymatidan Microsoft Defender xizmati holatini baholash. BitLocker ijobiy natijasi uchun `ProtectionStatus` va `ConversionStatus` bir-biriga mos bo‘lishi kerak. To‘liq, zid, takroriy va yetishmagan dalillarni CIM namunalari bilan tekshirish. [Microsoft BitLocker hujjati](https://learn.microsoft.com/en-us/windows/win32/secprov/getconversionstatus-win32-encryptablevolume)
- [x] **Linux, LNX-08, LNX-15 va LNX-19.** Mavjud SSH konfiguratsiyasi, `timedatectl` va `getenforce` dalillaridan nazorat chiqarish. Takrorlangan, kesilgan va yaroqsiz javoblarni ajratish. SELinux nazorati tizim rejimini, vaqt nazorati o‘lchov paytidagi sinxronizatsiyani ko‘rsatadi. [OpenSSH konfiguratsiyasi](https://man.openbsd.org/sshd_config) · [Red Hat SELinux hujjati](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/changing-selinux-states-and-modes_using-selinux)
- [x] **Active Directory, AD-025–AD-030 va AD-032.** Mavjud domen siyosati atributlaridan murakkablik va qaytariladigan shaklda saqlash holatini aniqlash. Uzunlik, parollar tarixi, amal qilish va hisobni bloklash qiymatlarini kuzatuv sifatida ko‘rsatish. Asosiy domen siyosati doirasi saqlanadi. Siyosat dalili uchun ruxsat xatosi alohida qayd etiladi. [Microsoft `pwdProperties` hujjati](https://learn.microsoft.com/en-us/windows/win32/adschema/a-pwdproperties)
- [x] **Birlashtirish va qabul dalili.** Mavjud audit dalili hamda muvofiqlik hisobida `pass`, `finding`, `observed` va `not_checked` holatlarini sinash. Texnik topshiriq katalogidagi 316 kod va sarlavhani tekshirish. Real WinRM, Linux distributivlari va AD laboratoriyasi qabuli alohida qoladi.

## Windows tekshiruvi, 2026-12-08

- `scripts/check.ps1` frontend buildi, JavaScript sintaksisi, 20 ta frontend va 198 ta backend testidan o‘tdi.
- Nazorat sinovlari CIM, SSH va LDAPS javoblarining oflayn namunalaridan foydalandi. Linux vaqt topilmasi tekshiruv bilan bir xil dalil xeshini oldi va muvofiqlik natijasiga uzatildi. `ldap3` atributlari va asl muddat qiymatlari bilan regressiya tekshirildi.
- Texnik topshiriq DOCX faylidagi 316 kod va sarlavha katalog bilan mos. Tegishli bandlarning laboratoriya qabul holati ochiq.
