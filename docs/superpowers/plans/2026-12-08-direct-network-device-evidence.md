# 5-bosqich. Qurilmadan bevosita o‘qiladigan VLAN, ACL va qo‘shni dalillari

**Maqsad** — auditor hisob omboridan tanlagan, bitta raqamli IP manzilga bog‘langan hisob yordamida qurilma modeli va konfiguratsiya dalillarini mavjud audit oqimida saqlash.

1. **SNMPv3 moslik profili.** Mavjud `authPriv` hisobiga ixtiyoriy `equipmentProfile` va `expectedSysObjectId` maydonlarini qo‘shish. Profilning manzili bitta raqamli IP. Olingan model OID aynan mos kelganda `bridge-lldp` statik VLAN va LLDP jadvallarini, `bridge-lldp-cdp` shu jadvallar bilan birga Cisco CDP jadvalini o‘qiydi. Barcha so‘rovlar mavjud muddat, to‘xtatish amali va umumiy PDU chegarasidan foydalanadi.
2. **ACL o‘qish.** Bitta raqamli IPga bog‘langan `restconf` hisobi bilan HTTPS orqali IETF hardware modeli va konfiguratsiyadagi IETF ACL ma’lumotini o‘qish. Sertifikat va server nomi tekshiriladi. Jonli model `expectedModel`ga mos kelganda ACL nomi, qoidalar harakati va javobda taqdim etilgan yo‘nalishdagi biriktirishlar qayd etiladi. Qo‘llanmalar va hisobda qat’iy o‘qish yo‘llari ishlatiladi.
3. **Qabul.** Model mosligi, ruxsat rad etilishi, mos kelmagan modelda qo‘shimcha so‘rov yo‘qligi, noto‘g‘ri indeks, qisman javob va to‘xtatishni izolyatsiyalangan sinovlarda tekshirish. Haqiqiy model va dastur versiyasi bo‘yicha apparat tasdig‘i uchun kuzatuv matritsasini yuritish.

## Dalil chegaralari

- Mavjud audit doirasi va istisnolari amal qiladi. Moslik bahosi operator kiritgan model identifikatori bilan qurilma yuborgan qiymatni solishtiradi. Profilni tanlash apparat qabulidan o‘tganini anglatmaydi.
- Qo‘shnilar jadvali bir qurilma bildirgan dalildir. Undagi manzillarga qo‘shimcha ulanish rejalashtirilmaydi. VLAN yozuvlari, ACL konfiguratsiyasi va LLDP/CDP dalillari muvofiqlik yoki fizik ulanish xulosasini bermaydi.
- Sakrashlar, yozish, buyruq satri, ixtiyoriy URL yoki ixtiyoriy OID ishlatilmaydi. Javob va qator chegaralari bor. Qisman yoki yetishmagan ma’lumot ochiq holatda ko‘rsatiladi.

## Ish belgilari

- [x] SNMPv3 profil va VLAN, LLDP, CDP baholari.
- [x] HTTPS RESTCONF modeli va ACL bahosi.
- [x] Hisob ombori, audit oynasi, dalil va hisobot integratsiyasi.
- [x] Izolyatsiyalangan testlar, talablar katalogi va model mosligi hujjati.

## Sinov natijasi

- Windowsdagi `scripts/check.ps1` bajarildi. 22 ta frontend va 282 ta backend testi o‘tdi. Katalogdagi 316 talab kodi va sarlavhasi asl texnik topshiriqqa mos.
- Mahalliy SNMPv3 authPriv va HTTPS RESTCONF fixturelarida model mosligi, mos kelmaslik, sertifikat tekshiruvi, qisman natija, to‘xtatish hamda belgilangan chegaralar tekshirildi. API sinovida VLAN va ACL dalillari saqlangan audit hamda HTML hisobotda topildi.
- Chrome’dagi alohida profil orqali ikkala hisob saqlandi va audit formasida tanlandi. Kengaytirilgan SNMP profili uchun CIDR doirasi rad etildi.
- Model va firmware bo‘yicha real apparat qabuli uchun kelishilgan laboratoriya dalili kerak.
