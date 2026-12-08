# Windowsda ARKON Desktop bilan ishlash

Buyruqlarni `source` katalogidan bajaring. Skriptlar Pythonni quyidagi tartibda tanlaydi.

1. `-PythonPath` orqali berilgan mavjud Python fayli.
2. `source/.venv/Scripts/python.exe`.
3. `source/runtime/python.exe`.
4. Yonma-yon joylashgan `portable/runtime/python.exe`.

`portable`dagi interpreter va kutubxonalar bilan ishlaganda ham backend modullari `source`dan yuklanadi. Mahalliy frontend tekshiruviga Node.js va `npm.cmd` kerak.

## Tekshiruv

```powershell
powershell -NoProfile -File scripts/check.ps1
```

Buyruq frontend buildini, JavaScript sintaksisini, frontend testlarini va backend testlarini bajaradi. Bir bosqich xato qilsa, bajarish mumkin bo‘lgan qolgan bosqichlar davom etadi. Istalgan xato yakuniy chiqish kodini noldan farqli qiladi.

Windows PowerShell mahalliy skriptni standart siyosat bilan yuklamasa, ushbu jarayon uchun `RemoteSigned` bilan bajaring.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File scripts/check.ps1
```

Ma’lum interpreter bilan backend testlarini alohida bajarish uchun quyidagi buyruqlardan foydalaning.

```powershell
& ..\portable\runtime\python.exe -B -X utf8 scripts/dev.py test
& ..\portable\runtime\python.exe -B -X utf8 scripts/dev.py test backend.tests.test_dev_tools.SourceBootstrapTests
```

## Ishga tushirish

Standart buyruq Windows desktop oynasini ochadi va odatdagi `%LOCALAPPDATA%\ARKON` ma’lumot katalogidan foydalanadi. Ishga tushirish audit skanini avtomatik boshlamaydi.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File scripts/start.ps1
```

Tekshiruvni alohida ma’lumot katalogida bajaring.

```powershell
$arkonSmokeDir = Join-Path $env:TEMP ('ARKON-Desktop-smoke-' + [Guid]::NewGuid())
powershell -NoProfile -ExecutionPolicy RemoteSigned -File scripts/start.ps1 -DataDir $arkonSmokeDir
```

Brauzerni avtomatik ochmasdan lokal xizmatni ishga tushirish uchun `-Browser -NoOpen` bering. Xizmat faqat `127.0.0.1` manzilida tinglaydi. `-Port` orqali portni belgilang yoki avtomatik tanlash uchun `0` bering. Xizmatni `Ctrl+C` bilan to‘xtating.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File scripts/start.ps1 -Browser -NoOpen -DataDir $arkonSmokeDir -Port 8801
```
## Bu kompyuterdagi tayyor kirishlar

`D:/ARKON-Desktop/START_ARKON.cmd` native oynani, `D:/ARKON-Desktop/START_BROWSER.cmd` lokal brauzer rejimini ochadi. Ikkalasi `source/run_arkon.py` va sibling `portable/runtime/python.exe`ni ishlatadi; foydalanuvchi ma’lumotlari `D:/ARKON-Desktop/data`da saqlanadi. Birinchi administratorni foydalanuvchi o‘zi yaratadi. Bu kirishlar tekshiruvdagi `scratch/` ma’lumotlaridan alohida.
