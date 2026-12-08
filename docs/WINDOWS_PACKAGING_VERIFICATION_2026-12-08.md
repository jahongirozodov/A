# Windows tarqatish bosqichi tekshiruvi

2026-12-08. Windows 11 build 26300, Python 3.14.10 x64, Node.js v22.21.0 va Inno Setup 6.7.3. Ishlab chiqish katalogi `D:/ARKON-Desktop/source`. Yig‘im natijalari `D:/ARKON-Desktop/artifacts/2.0.1`da.

| Tekshiruv | Natija |
|---|---|
| Umumiy `scripts/check.ps1` | Chiqish kodi 0, frontend build va sintaksis o‘tdi, 20/20 frontend, 139/139 backend. Yakuniy ishga tushirish PyInstaller yig‘ish virtual muhitida o‘tdi |
| Portable ZIPni ikki marta yig‘ish | 51 598 922 bayt, 4 213 fayl, har ikki yig‘imda bir xil SHA-256 `2595a35a672753ab8ff598d27615049d0e3a85b88900543fd26d7960f52d8e5f` |
| ZIP tarkibi | 4 184 runtime va provenance fayli asl tasdiqlangan ZIPga, 28 ilova fayli joriy manbaga baytma-bayt teng. Qo‘shimcha yig‘im manifesti versiya va xeshlarni bog‘laydi |
| Standalone x64 WebView2 fayli | 294 666 976 bayt. Authenticode holati `Valid`, imzolovchi Microsoft Corporation, SHA-256 `e5b687c6ac28691e4d367f2f697e702f387cac7d41c3eacb28a81af1661ad81b` |
| WPF katalogi himoyasi | Izolatsiyalangan sinovda WPF fayli bor papkaga Inno o‘rnatishi 7 kodi bilan to‘xtadi. Markerning SHA-256 qiymati saqlandi va ARKON Python fayllari yozilmadi |
| Yaroqsiz stage yoki versiya | `master.key` bo‘lgan stage va stagega mos kelmaydigan `-Version` kompilyatsiyadan oldin rad etildi |
| WebView2 prerequisite xatosi | Sun’iy runtime-yo‘q holatida sinov EXE 2 kodi qaytardi. Setup o‘rnatuvchi xatosini ko‘rsatib, ilova fayllarini yozmasdan to‘xtadi. Raw ISCC sinovida test PEM paketga kirmadi |
| O‘rnatish, yangilash, qaytish, o‘chirish | Bitta izolatsiyalangan profil va alohida AppId bilan 2.0.0 → 2.0.1 → 2.0.0. Har uch ishga tushirishda HTTP bootstrap va administrator kirishi ishladi. Tashkilot sozlamasi va audit jurnali yaxlitligi tekshirildi. SQLite `user_version` 0 dan 1 ga o‘tdi. O‘chirishdan so‘ng DPAPI kaliti va baza saqlandi. Oflayn WebView2 qo‘shilgan installer bilan zanjir takrorlandi va bu hostda mavjud runtime qayta o‘rnatilmadi |
| Oflayn wheelhouse orqali Windows source o‘rnatilishi | Asl paket xeshlari bilan 71 ta runtime dependency va pinned setuptools o‘rnatildi. `pip check` o‘tdi. Ataylab o‘zgartirilgan wheel alohida sinovda xesh nomuvofiqligi bilan rad etildi |
| PyInstaller compiled yig‘imi | 6.22.3 bilan oflayn wheelhouse’dan `ARKON_Desktop.exe` va uning `_internal` papkasi yig‘ildi. Birinchi urinish ko‘chirilgan `.spec` yonidan `index.html` qidirdi. Mutlaq manba yo‘llari va bo‘sh joyli katalog regressiyasi bilan tuzatildi. Tayyor EXE alohida katalogda `/api/bootstrap` va `/dashboard` uchun HTTP 200 qaytardi, 2.0.1 versiyasini bildirdi va DPAPI kaliti yaratdi. Compiled layoutdan Inno Setup EXE ham yig‘ildi |

Yig‘imning Microsoft qismi Inno o‘rnatuvchisida alohida tanlov. Microsoft runtime bu Windowsda avvaldan ro‘yxatdan o‘tgan. Toza VMdagi yangi WebView2 o‘rnatilishi Windows Sandbox yoki mavjud VM ochilganda alohida qabul qilinadi. Alohida paketdan native oynani ochish uchun ishlatilgan `Start-Process` tekshiruvi avtomatik ruxsat tekshiruvida `blocked by policy` sababi bilan rad etildi. Joriy dalil real o‘rnatilgan backendning brauzer rejimini va avvalgi bosqichdagi manbadan ochilgan native oynani qamraydi.

O‘rnatuvchi va ZIP ARKON tijorat imzosisiz yig‘ildi. Paket ichidagi WebView2 fayli Microsoft tomonidan imzolangan. SHA-256 yig‘indilari artifactlar bilan yonma-yon saqlanadi.
