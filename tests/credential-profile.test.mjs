import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

// The SNMPv3 account form offers the printer / IT IoT standard-MIB profile as an explicit, optional choice.
// The runtime builds the form in the browser, so this checks the shipped source and the built page together.
const runtime = await readFile(new URL('../src/desktop-runtime.js', import.meta.url), 'utf8');
const built = await readFile(new URL('../index.html', import.meta.url), 'utf8');

test('the SNMP account form has an unchecked-by-default printer and IT IoT option that is sent only when chosen', () => {
  for (const text of [runtime, built]) {
    assert.match(text, /<input type="checkbox" name="credentialDeviceProfile">/);
    assert.match(text, /if \(fd\.has\('credentialDeviceProfile'\)\) payload\.deviceProfile = 'printer-iot';/);
  }
  assert.doesNotMatch(runtime, /name="credentialDeviceProfile" checked/);
});

test('the option text names the read-only standard MIBs and what is never read', () => {
  assert.match(runtime, /HOST-RESOURCES, Printer-MIB, ENTITY-MIB va UPS-MIB/);
  assert.match(runtime, /Hujjat, ish nomi, foydalanuvchi va ekran matni o‘qilmaydi/);
});

test('a saved account with the profile is labelled so the operator can tell it apart', () => {
  assert.match(runtime, /value\.deviceProfile === 'printer-iot' \? label \+ ' · Printer \/ IoT' : label/);
});

test('the AD account form offers the directory read as a checked option that is sent only with an AD account', () => {
  for (const text of [runtime, built]) {
    assert.match(text, /<input type="checkbox" name="credentialDirectory" checked>/);
    assert.match(text, /if \(kind === 'ad'\) \{[^\n]*payload\.advanced = fd\.has\('credentialDirectory'\); \}/);
  }
  assert.doesNotMatch(runtime, /payload\.advanced[^\n]*\n\s*if \(kind === 'ssh'/);
});

test('the directory option names the read-only method and what is never read, and Domain Admin stays optional', () => {
  assert.match(runtime, /Oddiy domen hisobi yetarli\. Faqat o‘qish qidiruvlari ishlatiladi: LDAPS, sahifalab, ruxsat etilgan atributlar bilan; parol va kalit atributlari o‘qilmaydi/);
  assert.match(runtime, /Shart emas\. Domain Admin paroli standart holda faqat shu dastur xotirasida saqlanadi/);
  assert.match(runtime, /diskka, shifrlangan omborga, snapshotga va eksportga yozilmaydi/);
  assert.doesNotMatch(runtime, /doimiy saqlanmaydi/);
  assert.match(runtime, /katalogga tayangan AD nazoratlari \(domen tuzilmasi, imtiyozli hisoblar, parol siyosati, Kerberos, sertifikat shablonlari, LAPS va guruh siyosati\) baholanmaydi/);
  assert.doesNotMatch(runtime, /katalogga tayangan AD nazoratlari \(AD-/, 'the checkbox copy does not list technical control codes');
});

test('Domain Admin password is kept in memory only unless the administrator ticks the separate vault option, which is off by default and tied to Domain Admin', () => {
  for (const text of [runtime, built]) {
    assert.match(text, /<input type="checkbox" name="credentialSavePassword" disabled>/);
    assert.doesNotMatch(text, /name="credentialSavePassword" checked/);
    assert.match(text, /if \(payload\.domainAdmin\) payload\.savePassword = fd\.has\('credentialSavePassword'\);/);
    assert.match(text, /case 'credential-domain-admin': changeCredentialDomainAdmin\(\); break;/);
    assert.match(text, /name="credentialDomainAdmin" data-real-change="credential-domain-admin"/);
    assert.match(text, /Domain Admin parolini shifrlangan omborda saqlash · ixtiyoriy/);
  }
  // Switching the connection kind away from AD clears Domain Admin and then the save option, so neither is ever sent for another protocol.
  assert.match(runtime, /if \(kind !== 'ad'\) form\.elements\.credentialDomainAdmin\.checked = false;\n\s*changeCredentialDomainAdmin\(\);/);
  assert.match(runtime, /if \(!available\) save\.checked = false;\n\s*save\.disabled = !available;/);
});

test('the credential dialog does not promise an encrypted vault for a password that stays in memory', () => {
  for (const text of [runtime, built]) {
    assert.match(text, /Parol va kalit shifrlangan omborda saqlanadi, qayta ko‘rsatilmaydi va hisobotga chiqarilmaydi\. Istisno: Domain Admin paroli standart holda omborga yozilmaydi/);
    assert.doesNotMatch(text, /Shifrlab saqlash/, 'the save button is neutral: it saves the account, and only the optional tick writes the Domain Admin password to the vault');
    assert.doesNotMatch(text, /Parol va kalit shifrlanadi;/);
  }
});

test('the account vault says where each password is kept and never offers an expired in-memory password as saved', () => {
  const begin = runtime.indexOf('  function passwordStorageLabel(v) {'), end = runtime.indexOf('  function credentialLabel(', begin);
  assert.ok(begin > 0 && end > begin);
  const context = vm.createContext({});
  vm.runInContext(runtime.slice(begin, end) + '\nthis.label = passwordStorageLabel;', context);
  const label = context.label;
  assert.equal(label({ passwordStorage: 'session', hasPassword: true, domainAdmin: true }), 'Parol sessiyada (faqat xotirada)');
  assert.match(label({ passwordStorage: 'session', hasPassword: false, domainAdmin: true }), /qayta kiriting/);
  assert.match(label({ passwordStorage: 'session', hasPassword: false, domainAdmin: true }), /muddat tugagan, audit tugagan yoki dastur qayta ishga tushgan/, 'all three ways the in-memory password goes away are named');
  assert.equal(label({ passwordStorage: 'vault', hasPassword: true, domainAdmin: true }), 'Parol shifrlangan omborda saqlangan');
  assert.equal(label({ passwordStorage: 'vault', hasPassword: true, domainAdmin: false }), 'Parol saqlangan');
  assert.equal(label({ passwordStorage: null, hasPassword: false }), '');
  assert.doesNotMatch(label({ passwordStorage: 'session', hasPassword: false }), /saqlangan/);
});

test('a saved AD account with the directory read switched off is labelled so the operator can tell it apart', () => {
  assert.match(runtime, /value\.kind === 'ad' && value\.advanced === false\) return label \+ ' · katalog o‘qilmaydi'/);
});

// Text fields hide their outline on :focus-visible and draw a box-shadow ring instead; the dialog checkboxes clear that
// shadow, so a checkbox needs its own visible outline or keyboard users cannot see where the focus is (WCAG 2.4.7).
const styles = await readFile(new URL('../src/styles.css', import.meta.url), 'utf8');

test('a keyboard-focused checkbox has its own visible outline that follows the generic input rule', () => {
  const generic = styles.indexOf('input:focus-visible,select:focus-visible,textarea:focus-visible{outline:none}');
  const checkbox = styles.search(/input\[type=checkbox\]:focus-visible,input\[type=radio\]:focus-visible\{outline:2px solid var\(--primary-text\);outline-offset:2px\}/);
  assert.ok(generic >= 0, 'generic input focus rule not found');
  assert.ok(checkbox > generic, 'checkbox outline rule must come after the rule that removes the outline');
  assert.match(built, /input\[type=checkbox\]:focus-visible,input\[type=radio\]:focus-visible\{outline:2px solid var\(--primary-text\)/);
});
