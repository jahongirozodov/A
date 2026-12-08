# ARKON Desktop Windows asosi — bajarish rejasi

> **Ijrochi agentlar uchun:** `subagent-driven-development` yoki `executing-plans` bilan vazifama-vazifa bajaring. Checkboxlar haqiqiy dalil olingach belgilanadi.

**Goal:** Shu Windows kompyuterida source kodini takrorlanadigan tarzda ishga tushirish, boshlang‘ich xatolarni tuzatish va TZ katalogi hamda Windows nazoratlarining to‘g‘riligini ta’minlash.

**Architecture:** Mavjud FastAPI, AuditEngine va lokal HTML interfeys saqlanadi. Portable runtime source kodiga aniq yo‘naltiriladi; arxivdagi portable nusxa o‘zgartirilmaydi. Nazoratlar `checks` va `findings` kontrakti orqali mavjud analysis qatlamiga ulanadi.

**Tech Stack:** Windows x64, paketdagi Python 3.14.10, FastAPI/NiceGUI/pywebview, SQLite/AES-GCM/DPAPI, Node.js va stdlib unittest.

**Spec:** `../specs/2026-12-08-windows-foundation-design.md`; asl TZ `D:/ARKON-Desktop/inputs/ARKON_Desktop_Texnik_topshiriq_v1.2.docx`.

## Global Constraints

- Lokal API faqat `127.0.0.1`; hozirgi testlar nazoratli localhost servislariga cheklanadi.
- Noma’lum va kesilgan dalil `pass` emas; yakuniy snapshot o‘zgarmas.
- Domain Admin ixtiyoriy, faqat AD uchun; SCADA/ASUTP qamrovdan tashqarida.
- Credentiallar log, git, export va UI storagega kirmaydi.
- Asl input va `portable/` nusxasi o‘zgartirilmaydi; kod faqat `source/`da o‘zgaradi.
- 316 talab kodi bilan to‘liqlik tekshiriladi; acceptance flaglari kod/test borligi uchun `true` qilinmaydi.

## Review Focus

- Embedded Python `_pth` sababli parent va child jarayonlari boshqa portable source kodini yashirin import qilishi.
- Windows `connect_ex` port refusal xatti-harakati bilan timeoutni bir xil talqin qilish; javobsiz hostni responsive deb belgilash.
- Windows codepagedagi Uzbek stdout/stderr JSONni buzishi; sirlar diagnostikaga chiqishi.
- Empty/malformed/truncated CIM recordlar compliance passga aylanishi yoki boshqa valid natijalarni yo‘qotishi.
- DOCX prose ichidagi kodni jadval talabi deb olish, takroriy ID va buzilgan sarlavhalarni yashirish.

---

### Task 1: Windows ishlab chiqish buyruqlari va subprocess izolyatsiyasi

**Files:**
- Create: `scripts/dev.py`, `scripts/check.ps1`, `scripts/start.ps1`, `backend/tests/test_dev_tools.py`, `docs/WINDOWS_DEVELOPMENT.md`.
- Modify: `tools/offline_admin.py`, `backend/tests/test_storage_reports.py` faqat child encoding/source import chegarasi kerak bo‘lsa.

**Interfaces:**
- `scripts/dev.py test [unittest target]` source root va source backendni portable yo‘llaridan oldin qo‘yadi, exit code bilan natija qaytaradi.
- `scripts/start.ps1 [-Browser] [-NoOpen] [-DataDir <path>] [-Port <n>] [-PythonPath <exe>]` source launcherini ochadi. Default foydalanuvchi data yo‘li o‘zgarishsiz; smoke uchun alohida data-dir ishlatiladi.
- `scripts/check.ps1 [-PythonPath <exe>]` frontend build/check/test va backend testlarni bajaradi; istalgan xato yakuniy nonzero natija beradi.

- [x] Mavjud offline-admin UTF-8 xatosini alohida test bilan qayta ko‘rsating; bootstrapning child va parentda source importini tekshiring.
- [x] Interpreter override → source `.venv`/`runtime` → workspace sibling portable runtime tartibida tanlang; topilmasa Uzbek ko‘rsatma bering. Global Python yoki dependency o‘rnatish shart emas.
- [x] Subprocess JSONini UTF-8 qilishni ishlab chiqaruvchi chegarada hal qiling; restore childda source backendni explicit kiriting.
- [x] `powershell -NoProfile -File scripts/check.ps1` va explicit runtime bilan testlarni bajaring. Runtime fayllari o‘zgarmaganini tasdiqlang.

### Task 2: Windows TCP refusal holati

**Files:** Modify `backend/arkon/network.py`; test `backend/tests/test_engine.py` va kerak bo‘lsa alohida network regressiya fayli.

**Interfaces:** `inspect_host(ip, ports, timeout, gate, server_name, tls_context)`ning mavjud return kontrakti saqlanadi: responsive/refused/timeout alohida, hech bir closed port open xizmatga aylantirilmaydi.

- [x] `NetworkTests.test_refused_port_is_responsive_not_offline`ni alohida ishga tushirib RED natijani saqlang; aniq winsock natijasini o‘lchang.
- [x] Root causega eng kichik tuzatishni kiriting. Haqiqiy refused va timeout uchun boshqa natijalarni saqlaydigan regressiya yozing.
- [x] Loopback network va engine testlari, so‘ng butun backend suite orqali GREENni tekshiring.

Ijroda aniqlangan sabab: bu host yopiq loopback portga `10035` timeout qaytardi, `10061` refusal bermadi. Transport kodi ikkala holatni allaqachon to‘g‘ri ajratadi. Mahsulot kodini o‘zgartirish o‘rniga test transport natijasini nazoratli beradi va timeoutni responsive deb belgilamaslikni ham tekshiradi. Haqiqiy HTTP/TLS loopback testlari saqlandi.

### Task 3: TZ katalogining yaxlitligi

**Files:** Create `scripts/check_requirements.py`, `backend/tests/test_requirements_catalog.py`; modify `docs/check-catalog.json`, `docs/REQUIREMENTS_STATUS.md`.

**Interfaces:** `read_requirement_rows(path: Path) -> dict[str,str]` DOCXdagi jadvalning `Kod` sarlavhali ustunlaridan to‘liq kodlarni oladi, yonma-yon ikkita kod–sarlavha juftligini ham taniydi; `validate_catalog(catalog: dict, requirements: dict[str,str]) -> list[str]` o‘qiladigan xatolarni beradi. CLI `--source-docx <path>` bilan nonzero xato kodi qaytaradi.

- [x] Prosedagi `CAM-03`ni e’tiborsiz qoldiradigan, jadvaldagi asl sarlavhani oladigan synthetic DOCX testi; missing/duplicate/extra ID, noto‘g‘ri status va empty title testlari RED bo‘lsin.
- [x] Validatorni implementatsiya qiling, barcha 12 `CON` bandini dalilga mos konservativ status bilan qaytaring, `CAM-03`ni tuzating. Noma’lum implementatsiyani taxmin bilan `implemented` qilmang.
- [x] Asl DOCXga qarshi barcha 316 ID va sarlavhani tekshiring; mavjud statuslarning qabul flaglarini o‘zgartirmang.
- [x] Katalog testlari va CLI GREEN natijasini yozing; hisobotdagi eski 304 sonini manba bilan aniqlashtiring.

### Task 4: Windows nazoratlarining dalilli natijalari

**Files:** Modify `backend/arkon/collectors.py`; create `backend/tests/test_windows_controls.py`.

**Interfaces:** Mavjud `collect_windows(ip, credential, timeout, gate) -> dict` saqlanadi. `WIN-FIREWALL-PROFILE`, `WIN-SMB1`, `WIN-BITLOCKER-PROTECTION` IDlari finding va checkda bir xil; `analysis.enrich` o‘zgarmaydi.

- [x] Defender pass + SMBv1 enabled → SMB finding check va 100%dan kichik compliance; normalized mapping failed requirementni ko‘rsatsin — RED testi.
- [x] Firewall/BitLocker explicit xavfsiz holatlarda pass; missing/null/string/unknown/empty/truncated dalilda pass bo‘lmasin. Malformed bir class boshqa valid classni yo‘qotmasin.
- [x] CIM uchun bounded sentinel row va truncation metama’lumotini qo‘shing; to‘liq dalil talab qiladigan nazorat kesilgan ro‘yxatda pass bo‘lmasin. Secretlar stdin-only bo‘lib qolsin.
- [x] Yangi testlar va mavjud collector regressionlari GREEN; yakuniy butun suite o‘tsin.

### Task 5: Mahalliy qabul dalili va keyingi bosqich

**Files:** Create `docs/WINDOWS_BASELINE_2026-12-08.md`; update shu reja checkboxlari va `docs/ROADMAP.md` holati.

- [x] Butun Windows gate: build, check, Node test, backend suite; hisoblarni haqiqiy outputdan yozing.
- [x] Alohida data-dirda source appni `--browser --no-open` bilan oching, localhost readiness va setup sahifasini tekshiring; atrof tarmoq skanini boshlamang.
- [x] Native oynani ochib setup sahifasi ko‘rinishini kuzating; DPAPI key wrap/unwrap va restartni nazoratli data bilan tekshiring. Bajarilmagan narsa aniq qoladi.
- [x] Fresh review bilan spec va code qualityni tekshiring, material xatolarni tuzating, lokal commit qiling. Tarmoq qurilmasi, installer va production qabuli haqidagi da’vo bo‘lmasin.

## Butun mahsulotga o‘tish

Bu reja 1-bosqichga tegishli. `docs/ROADMAP.md` 2–8-bosqichlarni, qolgan funksiyalar va tashqi laboratoriya bog‘liqliklarini qamraydi; butun tizim tayyorligi bu rejaga tenglashtirilmaydi.
