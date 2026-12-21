// Render the built site without a server or external requests for local visual review.
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from '@playwright/test';

const dist = fileURLToPath(new URL('../../site/dist/', import.meta.url));
const out = fileURLToPath(new URL('../../.tmp/site-visual/', import.meta.url));
const origin = 'http://localhost';
await mkdir(out, { recursive: true });

const browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL || undefined });
try {
  for (const [size, width, height] of [['phone', 390, 844], ['desktop', 1280, 800]]) {
    const ctx = await browser.newContext({ viewport: { width, height }, colorScheme: 'light', reducedMotion: 'reduce' });
    const unexpected = [];
    await ctx.route('**/*', async route => {
      const { origin: host, pathname } = new URL(route.request().url());
      if (host !== origin) {
        unexpected.push(host);
        return route.abort();
      }
      const file = path.join(dist, decodeURIComponent(pathname), pathname.endsWith('/') ? 'index.html' : '');
      try { await route.fulfill({ path: file }); }
      catch { await route.fulfill({ status: 404, body: '' }); }
    });
    const page = await ctx.newPage();
    const visit = async url => assert.equal((await page.goto(origin + url)).status(), 200, url);
    const capture = async name => {
      await page.evaluate(async () => {
        await document.fonts.ready;
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth), true, `${name}: overflow`);
      await page.screenshot({ path: path.join(out, `${name}-${size}.png`), animations: 'disabled' });
    };

    await visit('/');
    await capture('home');
    await page.getByText('2 nodes', { exact: true }).click();
    const pair = page.getByRole('radio', { name: '2 nodes', exact: true });
    assert.equal(await pair.isChecked(), true);
    assert.equal(await page.locator('[data-topology="2"]').isVisible(), true);
    assert.match(await page.locator('[data-topology="2"] figcaption').innerText(), /\$99/);
    assert.equal(await pair.evaluate(el => getComputedStyle(el.nextElementSibling).backgroundColor !== getComputedStyle(el.closest('fieldset').querySelector('input:not(:checked) + span')).backgroundColor), true);
    await capture('cluster');
    await visit('/docs/');
    await capture('docs');
    await visit('/docs/quickstart/');
    await capture('quickstart');
    await visit('/docs/plugins/limits/');
    await capture('limits');
    const go = page.getByRole('tab', { name: 'Go', exact: true });
    await go.click();
    await go.evaluate(el => {
      el.closest('starlight-tabs').scrollIntoView();
      window.scrollBy(0, -120);
    });
    await capture('format');
    await visit('/docs/plugins/routing/');
    assert.equal(await page.getByRole('tab', { name: 'Go', exact: true }).getAttribute('aria-selected'), 'true');
    assert.deepEqual(unexpected, []);
    await ctx.close();
  }
} finally {
  await browser.close();
}
console.log(`Matched desktop and phone screenshots: ${out}`);
