# ARKON Desktop 2.0.1 ni Windowsga tarqatish

`ARKON_Desktop_2.0.1_x64_portable.zip` paketi joriy dastur va Python 3.14.10 x64 runtime bilan keladi. ZIPni yangi papkaga ochib, `START_ARKON.cmd` yoki `START_BROWSER.cmd`ni ishlating. Inno Setup brauzer yorlig‘ini va WebView2 mavjud bo‘lganda native yorliqni yaratadi. Standart o‘rnatish papkasi `%LOCALAPPDATA%\Programs\ARKON Desktop Audit`, ma’lumot joyi `%LOCALAPPDATA%\ARKON`. `D:/ARKON-Desktop`dagi dastlabki ish muhiti `D:/ARKON-Desktop/data`dan foydalanadi. Ma’lumotni boshqa joyga ko‘chirish uchun ichki shifrlangan zaxira va tiklash amalidan foydalaning.

WebView2 bilan yig‘ilgan paket Microsoft Evergreen Standalone x64 faylini o‘z ichiga oladi. Installer mavjud WebView2 runtime’ni aniqlaydi. Runtime bo‘lmagan Windowsda tanlangan oflayn komponent ishga tushadi va ARKON o‘rnatilishi davom etishidan oldin uning natijasi tekshiriladi. Brauzer yorlig‘i lokal xizmatni o‘rnatilgan brauzerda ochadi. [Microsoft tarqatish ko‘rsatmasi](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution#offline-deployment)

## Portable ZIP yig‘ish

Frontendni `npm.cmd run build` bilan qayta yig‘ing. Asl Windows arxivini `../inputs/manifest.json`dagi SHA-256 bilan tekshiring, so‘ng yangi chiqish yo‘lini bering.

```powershell
$inputManifest = Get-Content ../inputs/manifest.json -Raw | ConvertFrom-Json
$runtime = $inputManifest | Where-Object Name -eq 'ARKON_Desktop_Windows_x64_v2.0.zip'
& ../portable/runtime/python.exe -B -X utf8 scripts/rebuild_portable.py `
  --runtime-archive "../inputs/$($runtime.Name)" --runtime-sha256 $runtime.SHA256 `
  --output '../artifacts/ARKON_Desktop_2.0.1_x64_portable.zip'
```

`docs/WINDOWS_PORTABLE_REBUILD.json` joriy ilova versiyasi va manba fayllari xeshlarini, asl runtime arxivini hamda dependency lock xeshini o‘zaro bog‘laydi. Paketdagi CycloneDX va runtime provenance hujjatlari asl runtime yig‘imidan olingan. Paket ochilgandan yoki o‘rnatilgandan keyin tasdiqlangan emitentning ochiq kalitlarini `knowledge-public.pem` yoki `license-public.pem` nomi bilan joylang. Portable layout uchun `trust/`, compiled layout uchun `_internal/trust/` ishlatiladi. Yig‘ish papkasining `trust` katalogiga faqat `README.md` kiradi. Portable ZIP va compiled paket manba `baselines/*.json` fayllarini (SET-10: ARKON default, Windows, Linux, AD, Network) ham olib o‘tadi: ularsiz paket yig‘ilmaydi, chunki dastur ular bilan baseline ro‘yxatini tuzadi. Compiled paketda ular `--add-data` orqali `baselines` katalogiga, portable paketda ildizdagi `baselines/` ga joylanadi.

## Windows installer yig‘ish

Portable ZIPni yangi staging papkaga oching. `-StageDir` ichki `ARKON_Desktop` papkasini ko‘rsatadi. `-OutputDir` yangi natija katalogini ko‘rsatadi. MS imzosi va kutilgan SHA-256 ikkisi ham tasdiqlansa, wrapper WebView2 ni installer tarkibiga beradi. `-Version` berilganda u paket ichidagi versiya bilan mos bo‘lishi kerak.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File scripts/build_setup.ps1 `
  -StageDir 'D:/staging/ARKON_Desktop' -OutputDir 'D:/release' `
  -WebView2Installer 'D:/vendors/MicrosoftEdgeWebView2RuntimeInstallerX64.exe' `
  -WebView2Sha256 '<tasdiqlangan 64 belgili SHA-256>'
```

Windows source o‘rnatishi uchun `INSTALL_WINDOWS.cmd "D:\wheelhouse"` ishlatiladi. Wheelhouse ichida `requirements-bootstrap-windows.lock`, `requirements-windows.lock` dagi wheel yoki arxivlar bo‘lishi kerak. `proxy-tools` asl sdistdan lokal yig‘iladi. Compiled yig‘imda `requirements-build-windows.lock` dagi wheel fayllari ham kerak. Ikkala yo‘l `--require-hashes`, wheelhouse bilan `--no-index` rejimidan foydalanadi.

Shu kompyuterda `D:/ARKON-Desktop/inputs/windows-packaging` papkasida 78 faylli `wheelhouse`, Python 3.14.10 x64 NuGet arxivi, WebView2 Standalone va `provenance.json` saqlangan.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File scripts/build_windows.ps1 `
  -PythonPath 'D:/cpython/python.exe' -Wheelhouse 'D:/wheelhouse'
powershell -NoProfile -ExecutionPolicy RemoteSigned -File scripts/build_setup.ps1 `
  -Layout compiled -StageDir 'dist/ARKON_Desktop' -OutputDir 'D:/release'
```

Installer yig‘ish uchun mahalliy Inno Setup joyini `-IsccPath` bilan berish mumkin. Paket ichidagi default versiya compiled layoutda `ARKON_BUILD.json`dan olinadi. Ushbu ishlab chiqish yig‘imida ARKON Authenticode imzosi qo‘llanmagan. Imzolangan yig‘im uchun `build_windows.ps1` va `build_setup.ps1` ga `-CertificateThumbprint <40 hex>` (sertifikat joriy foydalanuvchi omborida, shaxsiy kalit bilan), ixtiyoriy `-TimestampServer <https://…>` va majburiylik uchun `-RequireSigned` beriladi: `-RequireSigned` sertifikatsiz darhol to‘xtaydi, imzodan keyin `scripts/verify_signatures.ps1` imzo holati (`Valid`), imzolovchi izi va (vaqt serveri berilsa) vaqt tamg‘asini tekshiradi, birortasi yetishmasa yig‘im xato bilan tugaydi. `scripts/sign_release.ps1` va `scripts/verify_signatures.ps1` alohida ham ishlaydi (kod imzolash EKU, sertifikat muddati va shaxsiy kalit tekshiriladi). Bu skriptlar Linuxdagi statik testlardan o‘tgan, Windowsda ishga tushirilmagan; sertifikat va imzolangan fayl yo‘q (SEC-12 `partial`). Tijorat maqsadi uchun Inno Setup nashriyotining litsenziya tavsiyalarini ko‘ring. [Inno Setup](https://jrsoftware.org/inno-setup/purchase)

## Yangilash va orqaga qaytish

1. Ilovani yoping va ichki shifrlangan zaxirani saqlang. Oldingi ishonchli installer va uning SHA-256 qiymatini saqlab qo‘ying.
2. Bir xil layout va AppId’dagi yangi installerni ishga tushiring. Ilovani ochib, profil va audit tarixi borligini tekshiring. Yangi ilova eski SQLite sxemasiga `user_version=1` qiymatini yozadi. 2.0.0 va 2.0.1 bir xil shifrlangan yozuv formatidan foydalanadi.
3. Ushbu ikki versiya orasida qaytish uchun ilovani yoping va avvalgi versiyaning o‘rnatuvchisini ayni ilova papkasiga ishga tushiring. Layoutni almashtirish uchun avval eski ilova paketini o‘chiring. Ilovadan tashqaridagi ma’lumot katalogi o‘chirishdan keyin saqlanadi.

Amaldagi paket va moslik chegarasini kuzating. `maxAppVersion=2.0.0` bilan imzolangan knowledge paketi uchun 2.0.1 ni qamraydigan yangilangan imzoli paket kerak. Keyingi sxema o‘zgarishlari uchun versiyalararo qaytish qaytadan sinovdan o‘tkaziladi. Ushbu yo‘l operator qo‘lda ishga tushiradigan o‘rnatuvchilar orqali bajariladi.
