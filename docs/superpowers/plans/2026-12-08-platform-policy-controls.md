# 4-bosqich. Platforma nazoratlarini tashkilot mezonlari bilan kengaytirish

**Maqsad** — Windows, Linux va Active Directory uchun mavjud dalillardan qo‘shimcha nazorat chiqarish. Tashkilotning raqamli mezonlari audit siyosatida saqlanadi va audit natijasida ko‘rsatiladi.

**Qoidalar** — nazoratlar ruxsatli CIM, SSH va LDAPS javoblaridan olinadi. Raqamli mezon berilmaganda yaroqli o‘lchov `observed` bo‘lib qoladi. To‘liq va yagona dalil mezonga taqqoslanadi. Yetishmagan yoki noaniq dalil sababli ijobiy natija chiqarilmaydi. Asosiy domen parol siyosati, alohida hisob siyosati va LDAP ulanishi bo‘yicha xulosalarning har biri o‘z doirasida ko‘rsatiladi.

- [x] **Windows.** `WIN-DEFENDER-SIGNATURE-AGE` antivirus bazasi yangilanganidan beri o‘tgan vaqtni hisoblaydi. `WIN-FIREWALL-DEFAULT-INBOUND` standart kiruvchi ulanish sozlamasini baholaydi. `WIN-SMB-SIGNING` serverda imzo majburiyligini baholaydi. SMB shifrlash sozlamasi server darajasida ko‘rsatiladi. [Microsoft Defender](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mpcomputerstatus) · [Windows Firewall](https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile#-defaultinboundaction) · [SMB imzolash](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview)
- [x] **Linux.** `LIN-SSH-MAX-AUTH-TRIES` va `LIN-SSH-LOGIN-GRACE` amaldagi umumiy SSH qiymatlarini oladi. X11 yo‘naltirish, ochiq kalit va NTP holati alohida kuzatuv sifatida chiqadi. Kesilgan, takrorlangan yoki yaroqsiz javobdan o‘lchov chiqarilmaydi. [OpenSSH ma’lumotnomasi](https://man.openbsd.org/sshd_config) · [Systemd vaqt xizmati](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.timedate1.html#Properties)
- [x] **AD.** RootDSE dalilidan domen va forest funksional darajalari ko‘rsatiladi. LDAPS orqali tekshirilgan ulanishga alohida natija beriladi. `AD-PASSWORD-MIN-LENGTH`, `AD-PASSWORD-HISTORY` va `AD-LOCKOUT-THRESHOLD` o‘lchovlari tashkilot siyosati bilan solishtirilishi mumkin. [Microsoft domen darajasi](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6dd88965-8feb-4369-ae7e-075985da8071) · [Microsoft forest darajasi](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/d49624d0-9320-4368-8b0c-a7998ac2abdb)
- [x] **Tashkilot siyosati.** `/api/policy` ixtiyoriy `platformThresholds` qiymatlarini tekshiradi. Audit amaldagi siyosat versiyasini, dalilni va taqqoslash natijasini saqlaydi. Mezonlar auditning haqiqiy Windows, Linux va AD dalillariga tatbiq qilinadi. [Sozlash qo‘llanmasi](../../LOCAL_API.md#platforma-nazoratlari-mezonlari)
- [x] **Sinov.** Uch platformaning oflayn namunalari, siyosat ruxsatlari, muvofiqlik va hisobot oqimi, hujjatlar katalogi va to‘liq Windows gate tekshirildi. Real yig‘ish muhitlaridagi qabul sinovlari ochiq.

## Windows tekshiruvi, 2026-12-08

- `scripts/check.ps1` frontend buildi, JavaScript sintaksisi, 20 ta frontend va 224 ta backend testidan o‘tdi. Asl DOCX bilan 316 talab kodi va sarlavhasi mos.
- CIM, SSH va LDAPS namunalari audit siyosati bilan birga sinovdan o‘tdi. Bir xil yakuniy audit qayta boyitilganda topilmalar takrorlanmadi. Versiya `/api/policy` va `/api/settings` orqali ketma-ket oshishi tekshirildi.
- Salbiy sinovlar yaroqsiz yoki zid dalil, muvaffaqiyatsiz LDAP so‘rovi va ikkala SMB protokoli o‘chirilgan server sozlamasini qamrab oldi.

## Ochiq ishlar

Windows UAC, Secure Boot va GPO, Linux AppArmor va zaxira nusxalash, AD’da hisobga tatbiq etilgan maxsus siyosatlar va LDAP imzolash talabi uchun alohida dalil va sinovlar kerak. Qolgan bandlarning holati talablar katalogida yuritiladi. [Talablar katalogi](../../check-catalog.json) · [Talablar holati](../../REQUIREMENTS_STATUS.md)
