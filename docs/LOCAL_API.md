# Lokal API 2.0

Base URL faqat `http://127.0.0.1:<local-port>`. CORS yo‘q. Host/Origin/Fetch Metadata tekshiriladi. Har mutatsiya uchun session cookie va bootstrapdan olingan `X-CSRF-Token` kerak. Login/setup ham anonymous-session CSRF bilan ishlaydi. Boshqa originlardan so‘rovga ruxsat berish uchun bu himoyani o‘chirmang.

## Yagona audit

```json
{
  "scope": "192.168.10.0/24",
  "exclusions": ["192.168.10.1"],
  "ports": [22, 80, 443, 445, 3389, 5986],
  "timeoutMs": 1500,
  "concurrency": 16,
  "maxHosts": 4096,
  "credentialIds": [],
  "authorization": {"confirmed": true, "expiresAt": "<operatorning kelajakdagi ISO vaqti>"}
}
```

Bu namuna avtomatik ishga tushmaydi. Haqiqiy ruxsatli doira va kelajakdagi timezone-aware expiry operator tomonidan kiritiladi. `POST /api/audits` snapshot qaytaradi, `GET /api/audits/{id}` jonli yoki saqlangan dalil, `POST .../control` action=`pause|resume|stop`.

Snapshot: `schemaVersion`, `auditId`, `source`, `demo`, `startedAt`, `finishedAt`, `scope`, `coverage`, `devices`, `findings`, `events`, `modules`, `partial`, `complete`, `resultStatus`, `checkMetrics`, `risk`, `compliance`, `snapshotIntegrity`, `findingWorkflow`. `source=network` real collector, `source=import` tashqi dalil. Haqiqiy API demo snapshot yaratmaydi.

## Endpointlar va vakolat

| Endpoint | Amal | Vakolat |
|---|---|---|
| `/api/bootstrap` | Lokal capability, auth holati, CSRF | Anonymous |
| `/api/setup`, `/api/login` | Birinchi admin / kirish | Anonymous + CSRF |
| `/api/logout`, `/api/password`, `/api/activity` | Chiqish, parol, haqiqiy faollik | Auth + CSRF |
| `/api/audits` GET | Tarix | Barcha hisoblar |
| `/api/audits` POST, `/{id}/control` | Yangi audit / boshqarish | Admin, auditor |
| `/api/inventory`, `/api/findings` | Dalillar | Barcha hisoblar |
| `/api/audits/{id}/findings/{findingId}` PATCH | Workflow | Admin, auditor; risk acceptance faqat admin |
| `/api/audits/{id}/report` | `format`, `type`, `compareId` | Barcha hisoblar |
| `/api/compare?older=...&newer=...` | Konservativ taqqoslash | Barcha hisoblar |
| `/api/vault` GET | Faqat redacted metadata | Admin, auditor |
| `/api/vault` POST/DELETE | Scoped sirlar | Admin |
| `/api/users` GET/POST/PATCH | Hisoblar | Admin |
| `/api/settings`, `/api/policy`, `/api/compliance` | GET / PUT | GET auth; PUT admin |
| `/api/import` | JSON/CSV/XLSX/XML/TXT | Admin, auditor |
| `/api/backup`, `/api/restore`, `/api/retention/prune` | Saqlash boshqaruvi | Admin |
| `/api/knowledge`, `/api/license` | Holat / signed import | GET auth; POST admin |
| `/api/license/request` | `.arkreq` | Admin |
| `/api/logs` | Audit chain | Admin; auditor o‘z cheklangan amallari |
| `/api/catalog` | TZ implementatsiya holati | Auth |

Oddiy importlar32 MiB, restore128 MiB. `filename` faqat basename, `contentBase64` valid base64. XML entity/DTD, archive traversal va unsupported formats rad etiladi.

## Exclusive mutatsiyalar

Restore, knowledge update va retention audit aktiv yoki workerlar hali tugayotgan bo‘lsa409 qaytaradi. Restore bilan bir vaqtda navbatga tushgan start eski session bilan davom eta olmaydi. Account role/password/disabled o‘zgarishi sessionlarni bekor qiladi; frontend qayta loginni ochadi.

## Xatolar

400 — invalid input;401 — login/session;403 — CSRF/origin/role/license;404 — yo‘q yozuv;409 — conflicting lifecycle;413 — transport hajmi;429 — login rate limit. Server xatosi sirli tracebackni HTTPga chiqarmaydi. Frontend xatoni yashirmasdan ko‘rsatadi; haqiqiy xizmat ulanmadi degan vaziyatda demo natija chiqarmaydi.
