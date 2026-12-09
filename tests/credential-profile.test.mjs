import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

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
  assert.match(runtime, /Shart emas\. Hisob boshqa hisoblar kabi shifrlangan omborda saqlanadi; kerak bo‘lmasa Hisoblar omboridan o‘chiring\./);
  assert.doesNotMatch(runtime, /doimiy saqlanmaydi/);
  assert.match(runtime, /AD-001…AD-024 nazoratlari baholanmaydi/);
});

test('a saved AD account with the directory read switched off is labelled so the operator can tell it apart', () => {
  assert.match(runtime, /value\.kind === 'ad' && value\.advanced === false\) return label \+ ' · katalog o‘qilmaydi'/);
});

// Text fields hide their outline on :focus-visible and draw a box-shadow ring instead; the dialog checkboxes clear that
// shadow, so a checkbox needs its own visible outline or keyboard users cannot see where the focus is (WCAG 2.4.7).
const styles = await readFile(new URL('../src/styles.css', import.meta.url), 'utf8');

test('a keyboard-focused checkbox has its own visible outline that follows the generic input rule', () => {
  const generic = styles.indexOf('input:focus-visible,select:focus-visible,textarea:focus-visible{outline:none}');
  const checkbox = styles.search(/input\[type=checkbox\]:focus-visible,input\[type=radio\]:focus-visible\{outline:2px solid var\(--accent-text\);outline-offset:2px\}/);
  assert.ok(generic >= 0, 'generic input focus rule not found');
  assert.ok(checkbox > generic, 'checkbox outline rule must come after the rule that removes the outline');
  assert.match(built, /input\[type=checkbox\]:focus-visible,input\[type=radio\]:focus-visible\{outline:2px solid var\(--accent-text\)/);
});
