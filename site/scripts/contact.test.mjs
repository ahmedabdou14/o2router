import assert from 'node:assert/strict';
import { test } from 'node:test';
import { contactDetails } from '../src/data/contact.mjs';

test('unset and empty addresses use the default contact address and link', () => {
  for (const value of [undefined, '']) {
    assert.deepEqual(contactDetails(value), {
      configured: false,
      contactEmail: 'ahmedabdou1410@gmail.com',
      mailtoHref: 'mailto:ahmedabdou1410@gmail.com?subject=O2%20Router%20deployment%20inquiry',
    });
  }
});

test('one bare address preserves its display and copy value, including plus aliases', () => {
  for (const address of ['ops.team@example.invalid', 'ops+release@eu.example.invalid']) {
    const { configured, contactEmail, mailtoHref } = contactDetails(address);
    assert.equal(configured, true);
    assert.equal(contactEmail, address);
    assert.equal(decodeURIComponent(new URL(mailtoHref).pathname), address);
  }
  assert.match(contactDetails('ops+release@example.invalid').mailtoHref, /^mailto:ops%2Brelease@/);
});

test('URI delimiters in a local part are encoded, not interpreted as headers or fragments', () => {
  const address = 'ops?cc=x&mode#frag%2F/extra@example.invalid';
  const { contactEmail, mailtoHref } = contactDetails(address);
  const link = new URL(mailtoHref);
  assert.equal(contactEmail, address);
  assert.equal(decodeURIComponent(link.pathname), address);
  assert.equal(link.hash, '');
  assert.deepEqual([...link.searchParams], [['subject', 'O2 Router deployment inquiry']]);
});

test('malformed, non-bare, and whitespace-only values fail with a build configuration error', () => {
  for (const value of [
    ' ', 'ops@example.invalid\n', 'ops@example.invalid\r\nBcc: other@example.invalid',
    'Ops <ops@example.invalid>', '"ops team"@example.invalid', 'ops@example.invalid,other@example.invalid',
    'mailto:ops@example.invalid', 'ops@@example.invalid', 'ops..team@example.invalid',
    'ops@localhost', 'ops@-example.invalid', 'ops@example.invalid?cc=x',
    `${'a'.repeat(65)}@example.invalid`, `ops@${'a'.repeat(64)}.invalid`,
  ]) {
    assert.throws(() => contactDetails(value), /^Error: PUBLIC_CONTACT_EMAIL must be one bare email address/, JSON.stringify(value));
  }
});
