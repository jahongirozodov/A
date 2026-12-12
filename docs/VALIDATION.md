# ARKON 2.0 — bajarilgan tekshiruvlar

Sana: **08.12.2026**. Muhit: Linux, Python 3.12.16, Node.js, QtWebEngine/Chromium 83. Native Windows execution bu muhitda mavjud emas. Quyidagi natijalar amalda bajarilgan tekshiruvlar; reja yoki kutilgan natija emas.

## Avtomatik tekshiruvlar

| Tekshiruv | Natija |
|---|---:|
| `npm run build` | Muvaffaqiyatli, UI resurslari inline/lokal |
| `npm run check` | Barcha source JS syntax tekshiruvlari o‘tdi |
| `npm test` | **20/20** fixture/regressiya testi |
| `python -m unittest discover -s backend/tests -v` | **87/87** backend testi, yakuniy ishga tushirishda 9.387 soniya |
| Desktopdagi haqiqiy HTTP/UI oqimi | **22/22** tekshiruv |
| Telefon o‘lchamidagi haqiqiy HTTP/UI oqimi | **22/22** tekshiruv |
| NiceGUI qobig‘ining server integratsiyasi | Haqiqiy root/iframe/dashboard/API va 6 lokal runtime resursi HTTP 200 |
| Python source compile | Backend, launcher va offline tools muvaffaqiyatli compile qilindi |

Mahalliy UI testi vaqtinchalik yangi Store, haqiqiy Uvicorn/FastAPI server va `127.0.0.1:8080`dagi nazoratli HTTP xizmat bilan ishladi. Brauzerda hisob yaratildi, audit formasi yuborildi, tarmoq dalili olindi, saqlandi va barcha asosiy bo‘limlar ochildi. Screenshot o‘rniga tayyor rasm fon qilib qo‘yilmagan; HTML/SVG/CSS render qilindi. UI va API bir-biridan uzilgan mock asosida sinovdan o‘tdi deb aytilmaydi — shu oqim haqiqiy HTTP orqali bajarilgan.

## Protokol va xavfsizlik dalillari

- Haqiqiy loopback TCP/HTTP/TLS: ochiq/refused/timeout farqi, redirectni kuzatmaslik, trusted/untrusted certificate farqi, cheklangan javob o‘qish.
- Haqiqiy SNMPv3 agent: authPriv GET/GETNEXT, 100-interface javobining bounded traversal va qisman holati, community/plaintext rad etilishi.
- Haqiqiy ONVIF test TLS server: WSSE PasswordDigest, SHA256 HTTP Digest, noto‘g‘ri CA/hostname holatida credentialli HTTP yuborilmasligi; DTD, redirect va tashqi XAddr kuzatilmasligi.
- Scope: CIDR/range/IPv6, duplicate/exclusion, juda katta scope expansion oldidan rad etish, hostname IP pinning, out-of-scope credential rad etilishi.
- Audit: pause snapshotni muzlatadi, stop qisman natijani saqlaydi, expiry yangi ishlarni to‘xtatadi, persistence failure tekshiruvni to‘xtatadi, bir modul xatosi boshqalarini buzmaydi.
- Windows/SSH/AD mock nazoratlari: stdin credential uzatish, read-only commandlar, strict known_hosts/TLS, Domain Adminni endpointga bermaslik, advanced AD limit/secret-attribute allowlist.
- Active Directory katalogi (AD-001…024, 09.12.2026): `ldap3` ulanishining sinov almashtiruvchisi (`backend/tests/ad_fixtures.py`) bilan sun’iy forest. Tekshirilgan holatlar: ruxsat etilgan atributlar va sir atributlari so‘rovi rad etilishi, sahifalash va kesilish, ruxsat rad etilishi, bo‘lim yo‘q, takroriy yoki buzilgan, tashkilot siyosati va to‘liq audit oqimi (`test_ad_*.py`). Bo‘sh javob: har bir bo‘lim uchun bo‘sh yig‘ish, to‘liq bo‘sh katalog, «to‘liq, bo‘sh» qilib o‘zgartirilgan dalil, siyosat qadamlari, `ad_summary` chidamliligi va muvaffaqiyatli, lekin bo‘sh katalog bilan to‘liq oqim (`test_ad_empty_answers.py`). Imtiyozli guruhlar (DnsAdmins, Key Admins, Enterprise Key Admins: a’zolar, nom va RID bo‘yicha qidirish, asosiy guruh, topilmagan, ruxsatsiz, kesilgan va bola domen holatlari), AD-024 vakillar ro‘yxati, nomlar konteksti bo‘yicha replikatsiya, takror kalitlari chegarasi, DC ga delegatsiya aniqligi va trust yo‘nalishi (`test_ad_groups_and_authority.py`). Yangi testlar eski xatolar qaytarilgan nusxada yiqilishi alohida tekshirilgan (mutatsiya sinovi, 15 ta test yiqildi). Bu haqiqiy domen kontrolleri emas: real Active Directory laboratoriyasida qabul ochiq, `validated=false`.
- Active Directory siyosatlari va himoya (AD-025…044, 09.12.2026): xuddi shu `ldap3` almashtiruvchisi (`ad_fixtures.py`: PSO, AD CS, LAPS sxemasi, GPO ulanishlari) va Windows natijalarining sun’iy yozuvlari bilan. Tekshirilgan holatlar: PSO, Kerberos, AD CS, LAPS va GPO bo‘limlarining o‘qilishi, ruxsat etilgan atributlar ro‘yxati va LAPS parol atributlari hech qachon so‘ralmasligi, ruxsatsiz, kesilgan, buzilgan, bo‘sh va takroriy javoblar (`test_ad_security_read.py`); AD-025…032 mezon bilan va mezonsiz (`test_ad_password_controls.py`, `test_ad_security_policy.py`); AD-035, 039, 040, 042, 043 (`test_ad_directory_controls.py`); AD-033, 034, 036, 037, 038, 041, 044 va DC reyestri o‘tishi (`test_ad_host_controls.py`, `test_windows_dc_read.py`); oflayn GPO e’loni (`test_ad_gpo_configuration.py`); Domain Admin parolini xotirada saqlash va ixtiyoriy omborga saqlash, diskda, snapshotda va eksportda parol yo‘qligi (`test_domain_admin_session.py`). Bu haqiqiy domen kontrolleri emas: real Active Directory laboratoriyasida qabul ochiq, `validated=false`; CVE yamoq isboti yo‘q.
- API: Host/Origin/Fetch Metadata/CSRF, rollar, yangi setupni takrorlamaslik, sirlarni response/SQLite recordidan ochiq topmaslik, login/session lifecycle.
- Restore/start race: eski sessiya bilan lock ortida kutgan start restore tugagach 401 oldi; engine.start umuman chaqirilmadi.
- Workflow: auditor ordinary update qila oladi; risk acceptance va mavjud acceptance shartlarini o‘zgartirish admin bilan cheklangan; oxirgi admin himoyalangan.
- Crypto/storage: ciphertext tamper, noto‘g‘ri backup paroli, audit chain, immutable snapshot, backup round-trip, scope/exclusion-aware inventar va retention.
- Restore crash: subprocess haqiqatan `os._exit` bilan knowledge almashtirilgan nuqtada to‘xtatildi; yangi Store eski DB+knowledge holatini tikladi.
- Offline trust: keygen→signed knowledge→verify, license signing/expiry/org/device, invalid signature/hash/schema/app version, ZIP symlink/path va rollback rad etilishi.
- Export: JSON/HTML/CSV/XLSX/DOCX/PDF/SVG/PNG haqiqiy fayllari, 6 report turi, Unicode, formula/HTML injection himoyasi, katta scope PDF, workflow va evidence xeshlarining ajratilishi.

## UI kuzatuvi

Desktop: **1672×941**. Telefon viewport: **390×844**, ichidagi butun desktop: **390×219.4916**. Gorizontal page overflow yo‘q. Login va audit dialoglari ikkala viewport ichida qoladi va uzun kontent scroll qilinadi.

Yangi o‘rnatishda namuna 254/236/12/82% raqamlari ko‘rsatilmaydi. Tekshiruvdagi nazoratli HTTP hostdan keyin: **1 aktiv, 1 past finding, 0 to‘liq tekshirilgan, 1 cheklangan, compliance «—»**. Internal credential bo‘lmagan host passga aylantirilmagan. Modules, history, devices, findings, topology, compliance, reports va settings sahifalarida xato qayd etilmadi.

Qt 83 da `replaceChildren` API moslik xatosi aniqlanib tuzatildi. Modul `name/label` normalizatsiyasi, eski browser flex-gap fallback, aniq `dd.MM.yyyy HH:mm` / Asia/Tashkent format va progress/coverage aria-label farqi tekshirildi. Ilova CSPsi renderer uchun kuchsizlantirilmadi; sinov rendereridagi eval-wrapper o‘zgartirildi.

## Windows paketida tekshirilgan va tekshirilmagan

Embedded Python 3.14.10 Windows x64 manbasi rasmiy SHA-256 bilan tekshirildi. Windows dependency resolver lock, wheel xeshlari, payloadlar, arxiv yo‘llari va kerakli fayllar packager tomonidan tekshiriladi; `WINDOWS_RUNTIME_PROVENANCE.json` va `SBOM.cdx.json` manifestlari beriladi. Native NiceGUI/pywebview parametr kontraktlari mavjud paket manbasidan tekshirildi. Windowsda MSHTMLga yashirin fallback bo‘lmasligi uchun `edgechromium` tanlangan.

NiceGUI shell route integratsiyasi Windows oynasini yaratish chegarasini headless serverga almashtirib sinovdan o‘tkazildi: wrapper iframe, local dashboard, native capability bootstrap va Vue/Socket.IO/Quasar resurslari lokal HTTP orqali to‘g‘ri yuklandi. Bu Windows WebView oynasi amalda ochilganini anglatmaydi.

**Bajarilmagan:** Windowsda native oynani ochish, DPAPI va WinRMni real hostda sinash, clean Windows offline installer, signing, barcha vendorlar interop, real SSH/AD lab, katta tarmoq discovery foizi, 24 soat/250–5000 aktiv benchmark, mustaqil security ko‘rigi. Shu sababli ushbu yetkazib berish signed production release yoki TZning to‘liq QA acceptance natijasi deb belgilanmagan.

## Qo‘shimcha cheklovlar

Database record tanasi shifrlangan, indeks metama’lumoti ochiq. Audit chain tashqi checkpoint yo‘qligida tail truncationni to‘liq aniqlamaydi. Logical/guruhlash topologiyasi real fizik LLDP/CDP xarita emas. Import va advisory candidate real scanner/patch tasdig‘ini almashtirmaydi. Hisobotning SHA-256si elektron imzo emas. To‘liq qolgan talablar `REQUIREMENTS_STATUS.md`da.

Avvalgi dizayn CLI context so‘rovi avtomatik ruxsat tekshiruvida bloklangan edi; o‘sha blok chetlab o‘tilmadi. Tasdiqlangan lokal reference va mavjud render vositasi ishlatildi. Tashqi dizayn CLI gate o‘tdi degan da’vo yo‘q.

## 2026-12-10: yakuniy regressiya (TZ 22, shu Linux muhiti)

Muhit: Linux, Python 3.13 (venv), Node.js; Windows, real qurilma, toza VM, imzolash sertifikati va yuklama laboratoriyasi bu muhitda yo‘q. Quyidagilar shu kompyuterda bajarilgan buyruqlarning natijasi; ular qabul dalili emas.

| Tekshiruv | Natija |
|---|---|
| `python -B -X utf8 scripts/dev.py test` (butun backend) | **3557 sinov, OK (7 o‘tkazib yuborilgan)**, 325 soniya; shundan oldingi bir xil to‘liq yurgizish ham yashil (3554) |
| `node scripts/build.mjs`, `npm run check`, `npm test` | Yig‘ish muvaffaqiyatli, sintaksis tekshiruvi o‘tdi, **249/249** frontend sinovi |
| `python scripts/check_requirements.py --source-docx <asl DOCX>` | 316 talab kodi va sarlavhasi DOCXga mos |
| `python scripts/i18n_extract.py check` | fallback ro‘yxati joriy |
| `python scripts/remaining_gaps.py --check` | `docs/REMAINING_GAPS.md` katalogdan hisoblangan raqamlar bilan mos |
| Brauzer (Chromium): `v3.js` va `ux.js` | Ikkala mavzu, o‘zbek va rus tili, 1280×800, 1366×768 va torroq 1024×700: konsol xatosi, gorizontal siljish yo‘q; `axe` 0 buzilish, 12 px dan kichik matn va 24×24 dan kichik tugma yo‘q, fokus halqasi yetishmasligi 0 |
| Qo‘lda yurib chiqish (barcha sahifa, Sozlamalar yorliqlari, oynalar, xato holatlari, jonli audit `127.0.0.1` ga) | HTTP 500 yo‘q, tashqi so‘rov yo‘q; ruscha interfeysda topilgan uch tarjimasiz joy tuzatildi (`ROADMAP.md`) |

Yangi sinovlar va ular nimani isbotlaydi (hammasi nazoratli localhost, faqat laboratoriya dalili):

- `backend/tests/test_input_robustness.py`: har bir yozuv yo‘li 21 xil noto‘g‘ri tuzilgan tana, noto‘g‘ri turdagi maydon, buzilgan XLSX/CSV va juda chuqur JSON uchun 500 bermaydi.
- `backend/tests/test_acceptance_lab.py`: QA-02, 03, 04, 10, 11, 12, 13, 14, 15, 16, 23, 24, 25 uchun laboratoriya dalili (har bir bandning katalogdagi `acceptanceNote` qismida nomlangan va haqiqiy qabul uchun nima kerakligi aytilgan). Bu sinovlarning kuchi mutatsiya bilan tekshirilgan: modul izolyatsiyasi va qayta tekshirishdagi takroriy dalil himoyasi o‘chirilgan nusxada 11 sinov yiqildi.
- `backend/tests/test_remaining_gaps.py`: hujjatdagi raqamlar skript natijasiga teng, har bir tugallanmagan kod bitta guruhda, QA bandlari `lab_evidence_only` yoki `not_validated` qoladi, `validated` hech bir kodda yo‘q, eslatilgan sinovlar mavjud.

**Bajarilmagan (bu muhitda mumkin emas):** QA-01…25 ning haqiqiy qabuli, real WinRM/AD/SSH/SNMP/ONVIF qurilmalar, toza Windows VM, imzolash, 250/1000/5000 aktiv va 24 soatlik yuklama, TZ 21.2 maqsadlarini o‘lchash, mustaqil xavfsizlik ko‘rigi, ruscha matnning ona tilida ko‘rigi. Ro‘yxat va har birini nima yopishi: [REMAINING_GAPS.md](REMAINING_GAPS.md).
